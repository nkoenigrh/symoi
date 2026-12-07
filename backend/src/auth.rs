//! User accounts, roles, passwords, sessions and the permission table.
//!
//! Roles are ordered: viewer < operator < admin. Every API route has a
//! minimum role in [`access`]; the middleware in `api::auth` enforces it.

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::http::Method;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{fmt, str::FromStr};

pub const SESSION_COOKIE: &str = "symoi_session";
/// a session ends after this much inactivity …
pub const SESSION_IDLE_HOURS: i64 = 12;
/// … and after this long at the latest
pub const SESSION_MAX_DAYS: i64 = 7;
pub const MIN_PASSWORD_LEN: usize = 12;
/// failed logins (per user name or IP) in this window count for the backoff
pub const FAILURE_WINDOW_MINUTES: i64 = 15;
pub const FREE_FAILURES: i64 = 5;
pub const MAX_BACKOFF_SECS: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "viewer" => Ok(Role::Viewer),
            "operator" => Ok(Role::Operator),
            "admin" => Ok(Role::Admin),
            _ => Err(format!("unknown role '{s}' (admin, operator or viewer)")),
        }
    }
}

// ---------------- passwords ----------------

pub fn hash_password(pw: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(pw.as_bytes(), &salt).expect("argon2 hash").to_string()
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

/// Hash compared against when the user does not exist, so that a login with
/// an unknown name takes as long as one with a wrong password.
pub fn dummy_hash() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| hash_password("symoi-no-such-user"))
}

/// Random password like `Xk3v-9fQp-7RtM-2bWz` (16 characters from 54 without
/// look-alikes, ~92 bit).
pub fn random_password() -> String {
    const CHARS: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    (0..4)
        .map(|_| (0..4).map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char).collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

pub fn validate_password(username: &str, pw: &str) -> Result<(), String> {
    if pw.chars().count() < MIN_PASSWORD_LEN {
        return Err(format!("the password needs at least {MIN_PASSWORD_LEN} characters"));
    }
    if pw.trim().to_lowercase() == username.trim().to_lowercase() {
        return Err("the password must not be the user name".into());
    }
    Ok(())
}

pub fn validate_username(name: &str) -> Result<(), String> {
    let ok = (1..=64).contains(&name.len())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c))
        && !name.starts_with(['.', '-']);
    if ok {
        Ok(())
    } else {
        Err("user names have 1–64 characters: letters, digits, '.', '_', '@', '-'".into())
    }
}

// ---------------- sessions ----------------

/// New session token and the hash stored in the database.
pub fn new_token() -> (String, String) {
    let bytes: [u8; 32] = rand::thread_rng().gen();
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let hash = token_hash(&token);
    (token, hash)
}

pub fn token_hash(token: &str) -> String {
    Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------- login backoff ----------------

/// Seconds a login has to wait after `failures` recent failed attempts:
/// 5 free attempts, then 15 s doubling up to 5 minutes.
pub fn backoff_secs(failures: i64) -> i64 {
    if failures < FREE_FAILURES {
        return 0;
    }
    let exp = (failures - FREE_FAILURES).min(10) as u32;
    (15i64 * 2i64.pow(exp)).min(MAX_BACKOFF_SECS)
}

// ---------------- initial admin ----------------

/// Create the initial `admin` account with a random password when there is
/// no user yet. Returns (user name, password) while that password is still
/// unchanged – it is printed on every start until then.
pub async fn ensure_initial_admin(pool: &PgPool) -> sqlx::Result<Option<(String, String)>> {
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM users").fetch_one(pool).await?;
    if count == 0 {
        let pw = random_password();
        sqlx::query(
            "INSERT INTO users (username, password_hash, role, must_change_password, bootstrap_password)
             VALUES ('admin', $1, 'admin', true, $2)",
        )
        .bind(hash_password(&pw))
        .bind(&pw)
        .execute(pool)
        .await?;
        audit(pool, None, None, "user_created", "initial admin account").await;
    }
    sqlx::query_as(
        "SELECT username, bootstrap_password FROM users WHERE bootstrap_password IS NOT NULL AND NOT disabled ORDER BY id LIMIT 1",
    )
    .fetch_optional(pool)
    .await
}

pub fn initial_login_banner(user: &str, pw: &str) -> String {
    let line = "=".repeat(60);
    format!(
        "\n{line}\n  Symoi initial login:  {user} / {pw}\n  Change the password after the first login (shown until then).\n{line}\n"
    )
}

/// Set a new random password that must be changed at the next login, end
/// all sessions of the user. Returns the password.
pub async fn reset_password(pool: &PgPool, user_id: i64) -> sqlx::Result<String> {
    let pw = random_password();
    sqlx::query("UPDATE users SET password_hash = $2, must_change_password = true, bootstrap_password = NULL WHERE id = $1")
        .bind(user_id)
        .bind(hash_password(&pw))
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1").bind(user_id).execute(pool).await?;
    Ok(pw)
}

pub async fn audit(pool: &PgPool, username: Option<&str>, ip: Option<&str>, action: &str, detail: &str) {
    if let Err(e) = sqlx::query("INSERT INTO audit_log (username, ip, action, detail) VALUES ($1, $2, $3, $4)")
        .bind(username)
        .bind(ip)
        .bind(action)
        .bind(detail)
        .execute(pool)
        .await
    {
        tracing::warn!("audit log entry not written: {e}");
    }
}

// ---------------- permissions ----------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// no login needed
    Public,
    /// any logged-in user, also before the forced password change
    Login,
    /// at least this role
    Role(Role),
}

/// Minimum access for an API route (`path` as registered in the router,
/// without the `/api` prefix, e.g. `/servers/{id}`). Routes missing here
/// need an admin; a test checks that every registered route is listed.
pub fn access(method: &Method, path: &str) -> Access {
    use Access::{Login, Public, Role as R};
    let read = *method == Method::GET || *method == Method::HEAD;
    match path {
        "/health" | "/version" | "/auth/login" => Public,
        "/auth/me" | "/auth/logout" | "/auth/password" => Login,
        // operators: run tasks, mute alarms, network analysis, console
        "/tasks/{id}/run" | "/groups/{id}/run" | "/servers/{id}/run" => R(Role::Operator),
        "/mutes" | "/mutes/{id}" if !read => R(Role::Operator),
        // topology: the graph and the stored report are visible to viewers,
        // the crawl runs as operator (it logs in to switches)
        "/topology/discover" => R(Role::Operator),
        // the graph and the stored discovery report are read-only
        "/topology" | "/topology/discovery" => R(Role::Viewer),
        p if p.starts_with("/net-analysis/") => R(Role::Operator),
        p if p.starts_with("/console/") => R(Role::Operator),
        // admins only, also for reading: keys, secrets (LLM, notification channels), users, audit, config
        p if p.starts_with("/ssh-keys")
            || p.starts_with("/users")
            || p.starts_with("/audit")
            || p.starts_with("/config/")
            || p.starts_with("/settings/llm")
            || p == "/settings/snmp"
            || p.starts_with("/notifications/")
            || p == "/playbooks/check"
            || p == "/servers/probe"
            || p == "/servers/{id}/test" =>
        {
            R(Role::Admin)
        }
        // everything else: viewers read, admins change
        _ if read => R(Role::Viewer),
        _ => R(Role::Admin),
    }
}

/// Paths a user with a pending forced password change may still use.
pub fn allowed_before_password_change(path: &str) -> bool {
    matches!(path, "/auth/me" | "/auth/logout" | "/auth/password")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_ordered_and_parse() {
        assert!(Role::Viewer < Role::Operator && Role::Operator < Role::Admin);
        for r in [Role::Viewer, Role::Operator, Role::Admin] {
            assert_eq!(r.as_str().parse::<Role>().unwrap(), r);
            assert_eq!(serde_json::to_value(r).unwrap(), serde_json::json!(r.as_str()));
        }
        assert!("root".parse::<Role>().is_err());
    }

    #[test]
    fn password_hash_and_verify() {
        let h = hash_password("correct horse battery");
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("correct horse batterY", &h));
        assert!(!verify_password("x", "not a hash"));
        assert_ne!(hash_password("same"), hash_password("same"), "salted");
        assert!(!verify_password("", dummy_hash()));
    }

    #[test]
    fn random_passwords() {
        let a = random_password();
        assert_eq!(a.len(), 19);
        assert_eq!(a.matches('-').count(), 3);
        assert!(a.chars().all(|c| c == '-' || c.is_ascii_alphanumeric()));
        assert!(!a.contains(['0', 'O', 'l', '1', 'I']), "no look-alikes: {a}");
        assert_ne!(a, random_password());
        assert!(validate_password("admin", &a).is_ok(), "random passwords satisfy the rules");
    }

    #[test]
    fn password_and_username_rules() {
        assert!(validate_password("bob", "short").is_err());
        assert!(validate_password("bob.builder1", "Bob.Builder1").is_err(), "not the user name");
        assert!(validate_password("bob", "long enough password").is_ok());
        assert!(validate_username("alice").is_ok());
        assert!(validate_username("a.b-c_d@example.com").is_ok());
        for bad in ["", "with space", "-x", ".x", "ü", &"a".repeat(65)] {
            assert!(validate_username(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn tokens_are_random_and_hashed() {
        let (t1, h1) = new_token();
        let (t2, _) = new_token();
        assert_eq!(t1.len(), 64);
        assert_ne!(t1, t2);
        assert_eq!(token_hash(&t1), h1);
        assert_ne!(t1, h1);
    }

    #[test]
    fn login_backoff() {
        assert_eq!((0..5).map(backoff_secs).collect::<Vec<_>>(), vec![0; 5]);
        assert_eq!(backoff_secs(5), 15);
        assert_eq!(backoff_secs(6), 30);
        assert_eq!(backoff_secs(8), 120);
        assert_eq!(backoff_secs(9), 240);
        assert_eq!(backoff_secs(10), 300);
        assert_eq!(backoff_secs(1000), 300);
    }

    #[test]
    fn banner_shows_the_login() {
        let b = initial_login_banner("admin", "abcd-efgh-ijkm-npqr");
        assert!(b.contains("admin / abcd-efgh-ijkm-npqr"));
    }

    #[test]
    fn access_rules() {
        use Access::{Login, Public};
        let g = Method::GET;
        let p = Method::POST;
        let put = Method::PUT;
        let d = Method::DELETE;
        assert_eq!(access(&g, "/health"), Public);
        assert_eq!(access(&p, "/auth/login"), Public);
        assert_eq!(access(&p, "/auth/password"), Login);
        assert_eq!(access(&g, "/servers"), Access::Role(Role::Viewer));
        assert_eq!(access(&g, "/servers/{id}/logs"), Access::Role(Role::Viewer));
        assert_eq!(access(&g, "/settings"), Access::Role(Role::Viewer));
        assert_eq!(access(&p, "/tasks/{id}/run"), Access::Role(Role::Operator));
        assert_eq!(access(&p, "/servers/{id}/run"), Access::Role(Role::Operator));
        assert_eq!(access(&g, "/mutes"), Access::Role(Role::Viewer));
        assert_eq!(access(&p, "/mutes"), Access::Role(Role::Operator));
        assert_eq!(access(&d, "/mutes/{id}"), Access::Role(Role::Operator));
        assert_eq!(access(&g, "/net-analysis/stream"), Access::Role(Role::Operator), "packet capture");
        assert_eq!(access(&p, "/servers"), Access::Role(Role::Admin));
        assert_eq!(access(&put, "/tasks/{id}"), Access::Role(Role::Admin));
        assert_eq!(access(&put, "/settings"), Access::Role(Role::Admin));
        assert_eq!(access(&g, "/ssh-keys"), Access::Role(Role::Admin));
        assert_eq!(access(&g, "/settings/llm"), Access::Role(Role::Admin));
        assert_eq!(access(&g, "/notifications/channels"), Access::Role(Role::Admin), "channels hold credentials");
        assert_eq!(access(&g, "/notifications/log"), Access::Role(Role::Admin));
        assert_eq!(access(&p, "/notifications/channels/{id}/test"), Access::Role(Role::Admin));
        assert_eq!(access(&g, "/config/export"), Access::Role(Role::Admin), "contains secrets");
        assert_eq!(access(&g, "/users"), Access::Role(Role::Admin));
        assert_eq!(access(&g, "/audit"), Access::Role(Role::Admin));
        assert_eq!(access(&p, "/servers/{id}/test"), Access::Role(Role::Admin));
        assert_eq!(access(&p, "/something/new"), Access::Role(Role::Admin), "unknown writes: admin");
        assert!(allowed_before_password_change("/auth/me"));
        assert!(!allowed_before_password_change("/servers"));
    }

    /// Every route registered in api/mod.rs gets a deliberate access level:
    /// new routes must be added to the list below (and to `access`).
    #[test]
    fn every_route_has_an_access_level() {
        let src = include_str!("api/mod.rs");
        let re = regex::Regex::new(r#"\.route\("([^"]+)",\s*([^\n]+)\)"#).unwrap();
        let methods = regex::Regex::new(r"(?:^|[.\s(])(get|post|put|delete)\(").unwrap();
        let mut found = Vec::new();
        for c in re.captures_iter(src) {
            for m in methods.captures_iter(&c[2]) {
                found.push(format!("{} {}", m[1].to_uppercase(), &c[1]));
            }
        }
        assert!(found.len() > 40, "routes parsed: {found:?}");
        let expected: &[(&str, &str)] = &[
            ("GET /health", "public"), ("GET /version", "public"), ("POST /auth/login", "public"),
            ("GET /auth/me", "login"), ("POST /auth/logout", "login"), ("POST /auth/password", "login"),
            ("GET /mutes", "viewer"), ("POST /mutes", "operator"), ("DELETE /mutes/{id}", "operator"),
            ("GET /ssh-keys", "admin"), ("POST /ssh-keys", "admin"), ("POST /ssh-keys/generate", "admin"), ("DELETE /ssh-keys/{id}", "admin"),
            ("GET /servers", "viewer"), ("POST /servers", "admin"),
            ("GET /servers/{id}", "viewer"), ("PUT /servers/{id}", "admin"), ("DELETE /servers/{id}", "admin"),
            ("POST /servers/probe", "admin"), ("POST /servers/{id}/test", "admin"),
            ("GET /groups", "viewer"), ("POST /groups", "admin"),
            ("GET /groups/{id}", "viewer"), ("PUT /groups/{id}", "admin"), ("DELETE /groups/{id}", "admin"),
            ("POST /groups/{id}/run", "operator"), ("POST /servers/{id}/run", "operator"),
            ("PUT /servers/{id}/tasks/{task_id}", "admin"),
            ("GET /servers/{id}/status", "viewer"), ("GET /servers/{id}/results", "viewer"),
            ("GET /servers/{id}/mac-history", "viewer"), ("GET /mac-trace", "viewer"),
            ("GET /servers/{id}/packages", "viewer"), ("GET /servers/{id}/logs", "viewer"), ("GET /logs/{id}", "viewer"),
            ("GET /task-kinds", "viewer"), ("GET /task-kinds/{kind}/playbook", "viewer"),
            ("GET /tasks", "viewer"), ("POST /tasks", "admin"),
            ("GET /tasks/{id}", "viewer"), ("PUT /tasks/{id}", "admin"), ("DELETE /tasks/{id}", "admin"),
            ("POST /tasks/{id}/run", "operator"), ("POST /playbooks/check", "admin"),
            ("GET /runs", "viewer"), ("GET /runs/{id}", "viewer"), ("GET /status", "viewer"),
            ("GET /settings", "viewer"), ("PUT /settings", "admin"),
            ("GET /config/export", "admin"), ("POST /config/import", "admin"),
            ("GET /settings/snmp", "admin"), ("PUT /settings/snmp", "admin"),
            ("GET /console/{id}", "operator"), ("GET /console/{id}/ws", "operator"),
            ("GET /settings/llm", "admin"), ("PUT /settings/llm", "admin"),
            ("POST /settings/llm/test", "admin"), ("POST /settings/llm/models", "admin"),
            ("GET /topology", "viewer"), ("GET /topology/discovery", "viewer"), ("POST /topology/discover", "operator"),
            ("GET /net-analysis/prefs", "operator"), ("PUT /net-analysis/prefs/{id}", "operator"),
            ("POST /net-analysis/probe/{id}", "operator"), ("POST /net-analysis/start", "operator"),
            ("POST /net-analysis/stop", "operator"), ("GET /net-analysis/state", "operator"),
            ("GET /net-analysis/stream", "operator"),
            ("GET /users", "admin"), ("POST /users", "admin"), ("PUT /users/{id}", "admin"),
            ("DELETE /users/{id}", "admin"), ("POST /users/{id}/reset-password", "admin"),
            ("GET /audit", "admin"),
            ("GET /notifications/channels", "admin"), ("POST /notifications/channels", "admin"),
            ("PUT /notifications/channels/{id}", "admin"), ("DELETE /notifications/channels/{id}", "admin"),
            ("POST /notifications/channels/{id}/test", "admin"), ("GET /notifications/log", "admin"),
        ];
        let label = |a: Access| match a {
            Access::Public => "public",
            Access::Login => "login",
            Access::Role(r) => r.as_str(),
        };
        let mut missing = Vec::new();
        for route in &found {
            match expected.iter().find(|(r, _)| r == route) {
                None => missing.push(route.clone()),
                Some((_, want)) => {
                    let (m, p) = route.split_once(' ').unwrap();
                    assert_eq!(label(access(&m.parse().unwrap(), p)), *want, "{route}");
                }
            }
        }
        assert!(missing.is_empty(), "routes without a deliberate access level: {missing:?}");
        for (r, _) in expected {
            assert!(found.contains(&r.to_string()), "listed but not registered: {r}");
        }
    }
}
