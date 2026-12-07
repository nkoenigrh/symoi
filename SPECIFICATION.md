# Symoi – Specification

Version: 0.0.45.
This document describes what Symoi is and must do. How to install and run it
is in [README.md](README.md). The exact request and response types are in
[docs/API.md](docs/API.md). Planned features are in [§ 12 Planning](#12-planning).

---

## 1. Purpose and scope

Symoi monitors and maintains a fleet of servers over SSH and shows their
state in a web UI:

- Linux servers (Debian, Ubuntu, Fedora, RHEL family, SUSE, Proxmox VE,
  Proxmox Backup Server)
- FreeBSD-based firewalls (pfSense, OPNsense)

For every server Symoi answers three questions:
1. Is it healthy (load, memory, disks, IO, network)?
2. What is its state (OS, packages, updates, services, containers, VMs,
   backups, logs)?
3. Does it need attention?

The answer to question 3 is a color (green / yellow / red / grey) plus a list
of issues.

Symoi also runs maintenance on request: updates, cleanup, reboot, and the
upgrade to the next distribution release. With an LLM it can analyze the
collected logs.

**Not in scope:**
- agents on the servers (only SSH + Python 3, as Ansible needs)
- metrics at sub-minute resolution
- chat integrations beyond webhooks (Slack, Teams, … can be fed by the
  webhook channel or ntfy / Gotify)

## 2. Principles

1. **One task kind = one playbook.** Every kind of data collection or
   maintenance is exactly one plain Ansible playbook in `ansible/playbooks/`:
   - It uses modules and standard commands, and parses their output with Jinja.
   - No helper scripts are copied to servers, there are no inline
     interpreters, and no task logic lives in the backend. The only
     exception is the LLM log analysis.
   - Playbooks are transparent, and every task can carry its own edited copy.
2. **Data from servers is untrusted.**
   - It is never templated by Ansible: data passed into a playbook is base64
     JSON decoded inside an expression.
   - Task parameters are validated against a per-kind whitelist.
   - Log content sent to an LLM is marked as untrusted data.
3. **Read-only by default.** Monitoring tasks change nothing. Maintenance
   tasks:
   - run only when explicitly started, after a confirmation in the UI
   - refuse to change anything without root or sudo
   - check before they act (the release upgrade checks only, unless asked)
4. **Every change ships with tests:** unit, playbook, API, frontend unit and
   browser tests.

## 3. Architecture

```
React/TS/Tailwind (Vite) ──/api──▶ Rust (Axum, Tokio, sqlx) ──▶ PostgreSQL
                                     │ scheduler (15 s tick)
                                     │ executor (bounded concurrency)
                                     ▼
                              ansible-playbook ──ssh──▶ servers
```

| Component | Responsibility |
|---|---|
| Frontend | Status dashboard, server views (tabs per capability), servers, groups, tasks, settings, network analysis |
| API (`backend/src/api`) | JSON REST under `/api`, authentication and authorization middleware |
| Scheduler | Starts due periodic tasks; retention cleanup; recovers runs interrupted by a restart |
| Executor | Runs a task on a server (semaphore `MAX_CONCURRENT_RUNS`, one run per task × server at a time), stores results, logs and runs, queues follow-up tasks |
| Runner (`ansible.rs`) | Private temp dir per run (0600 inventory with credentials, `vars.json` with parameters), timeout, kills the whole process group |
| Status (`status.rs`) | Latest data + thresholds + mutes → color + issues |
| Database | Configuration, results (JSON per kind), runs, log files, users, sessions, audit log |

**Deployment modes** (`scripts/run.sh`):
- `dev`: database container, backend and Vite on the host
- `host`: everything on the host, with a private PostgreSQL cluster
- `containers`: database, backend and an nginx frontend, each in a container

All modes are configured by `config.yaml`. A systemd user service starts
Symoi at boot.

## 4. Data model (PostgreSQL, migrations in `backend/migrations`)

| Table | Content |
|---|---|
| `servers` | name, host name, port, user, auth method (password / key), password, SSH key, sudo (become) + become password, enabled, capabilities |
| `ssh_keys` | name, type, public key, fingerprint, private key file |
| `server_groups`, `server_group_members` | groups of servers (n:m) |
| `tasks` | name, kind, parameters (JSON), interval, periodic, enabled, targets (all servers / groups / servers / excluded servers), own playbook text |
| `task_runs` | task, server, kind, status (running / success / failed), unreachable, error, output (truncated to 64 KiB), start, end, duration, `triggered_by` (user; NULL = scheduler) |
| `results` | server, task, run, kind, data (JSON, normalized to the kind's type), time |
| `log_files` | transferred log files (content, flags) per server and run |
| `settings` | general settings and LLM settings (JSON) |
| `mutes` | server (or all), category, subject (one entry or the whole category), until |
| `net_analysis_prefs` | per server: interface, tool, capture filter |
| `users`, `sessions`, `audit_log` | accounts, login sessions, security-relevant events (§ 9) |
| `notification_channels`, `notification_state`, `notification_log` | notification channels incl. secrets, the issues each channel last reported per server, delivery attempts (§ 8) |

Results, runs, logs and notification log entries older than `retention_days`
are deleted (the latest result per kind is always kept).

## 5. Servers, capabilities and task targets

- **Capabilities** describe what a server offers. They are detected by the
  *OS information* task, or set by hand / with *Probe capabilities* in the
  server dialog:
  - OS: `linux` or `freebsd` / `openbsd` / `netbsd` + `bsd`
  - software: `proxmox`, `pbs`, `pfsense`, `opnsense`, `apache`, `nginx`,
    `docker`, `podman`, `libvirt`, `lvm`, `lxc`

  Every OS information run replaces the stored capabilities.
- **Requirements:** every task kind declares what it needs (`requires`):
  - any server
  - `linux`
  - a specific capability

  Unsupported tasks are skipped by the scheduler, refused with a clear error
  when started explicitly, and their tabs are hidden.
- **Task targets:** all servers (also future ones), selected groups, and/or
  selected servers, minus excluded servers. Nothing selected = the task runs
  nowhere. The task dialog and the server's *Tasks* tab edit the same
  selection.
- **Seeding:** on first start, one task per kind is created.
  - Monitoring tasks are periodic. Packages, updates, OS info and logs run
    every 3600 s; the others use the default rate (600 s).
  - Maintenance and analyze tasks are manual.

## 6. Task kinds

Every kind has:
- a group (monitoring / maintenance / analyze)
- requirements
- documented parameters with defaults and limits
- a typed result

| Group | Kind | Collects / does | Requires |
|---|---|---|---|
| Monitoring | `cpu` | load average / CPU count | any |
| | `memory` | RAM, swap | any |
| | `io_pressure` | PSI io; fallback: iowait, disk utilization | linux |
| | `disk` | usage per filesystem | any |
| | `disk_io` | throughput, IOPS, latency, busy time per disk | linux |
| | `network` | ping a target, optional TCP port | any |
| | `net_io` | interface throughput, packets, errors, drops, link utilization | linux |
| | `os_info` | vendor, version, kernel, uptime, boot id, reboot required, capabilities | any |
| | `packages` | installed packages | any |
| | `updates` | upgradable and auto-removable packages (apt, dnf/dnf5/yum, zypper) | linux |
| | `logs` | log files + journal, last N bytes, classified errors / warnings | any |
| | `containers` | Docker / Podman containers | docker / podman |
| | `libvirt` | VMs, storage pools, networks | libvirt |
| | `lxc` | LXC / LXD / Incus containers | lxc |
| | `lvm` | VGs, PVs, LVs, thin pools, snapshots | lvm |
| | `services` | failed systemd units, required services | linux |
| | `disk_health` | SMART / NVMe, md RAID, ZFS pools | linux |
| | `vulnerabilities` | CVEs of the installed packages (OSV.dev opt-in, dnf advisories, pkg audit), severity, fixed version | any |
| | `proxmox` | quorum, nodes, guests, storages, backup jobs, PBS storages | proxmox |
| | `pbs` | datastores (usage, estimated full), GC, verify / sync / prune jobs, backup groups, failed tasks | pbs |
| | `backup_coverage` | every guest in a backup job has a recent backup on a monitored PBS (stored data only, no connection) | proxmox |
| | `pfsense` / `opnsense` | pf state, state table, rules, CARP, gateways, services | pfsense / opnsense |
| | `webserver` | Apache / nginx: running, enabled, config test, ports, vhosts, TLS expiry, logs, usage statistics | apache / nginx |
| Maintenance | `upgrade` | install updates, optional autoremove and reboot if required | linux |
| | `autoremove` | remove unneeded packages | linux |
| | `cleanup` | package cache, journal vacuum, old temp files (dry run possible) | linux |
| | `reboot` | reboot (optionally only if required), wait for it to come back | any |
| | `release_upgrade` | Fedora N → N+1, Debian → next stable, Ubuntu → next release; checks first | linux |
| Analyze | `log_analysis` | LLM verdict on the collected logs (backend-internal) | any |
| – | `custom` | own playbook; any JSON, optional `status` / `message` | any |

The detailed behaviour of each kind (matching rules, thresholds, phases) is
described in README.md and in the header comment of each playbook.

**Rules for maintenance kinds:**
- They need root or sudo and stop before changing anything otherwise.
- After them, the affected data is refreshed:
  - upgrade → updates, packages, OS info
  - reboot → OS info
  - cleanup → disk
  - release upgrade → OS info, updates, packages
- *Release upgrade*:
  - It checks privileges, the target release, free space, held packages and
    every release-dependent repository (HTTP test of the target suite /
    repodata).
  - Any error stops it before a change. Long steps run as async jobs on the
    server. apt sources are backed up and restored on failure.
  - Proxmox and containers are refused.

**Own playbooks** (`backend.custom_playbooks`):
- A task may carry an edited copy of a built-in playbook, or a custom one.
- It is syntax-checked on save. Its result must keep the built-in structure.
- An unchanged copy keeps following the built-in playbook.

## 7. Status evaluation

- **Colors:**
  - **red**:
    - unreachable, or no successful contact for `stale_after_seconds` (1800)
    - a critical threshold exceeded, or another critical issue (missing
      backup, failed verify, degraded LVM, crashed VM, …)
  - **yellow**: a warning threshold exceeded, updates available, log errors,
    a failed last run, or other warnings
  - **green**: no issues
  - **grey**: never contacted, or disabled
- **Default thresholds** (warn / critical), editable in Settings:

  | Metric | Warn | Critical |
  |---|---|---|
  | CPU load per core | 1.0 | 2.0 |
  | Memory % | 85 | 95 |
  | Disk % | 80 | 90 |
  | IO pressure % | 10 | 25 |
  | Disk busy % | 80 | 95 |
  | Link utilization % | 80 | 95 |

- **Issues** have a severity, a category (usually the kind) and an optional
  subject (one filesystem, guest, datastore, …).
- **Mutes** silence an issue per subject, per category, or for the whole
  server, for a chosen duration (default choices 5 min, 1 day, 1 week,
  indefinitely).
- Cluster-wide data (Proxmox) raises issues only on the node the guest runs
  on.

## 8. Further features

- **Network analysis:**
  - On demand, tcpdump or tshark runs on one or more servers.
  - The output is streamed live (SSE) per server, or merged and sorted by
    time.
  - Timestamps are anchored to the controller clock: one offset per capture,
    taken from the first line.
  - Changing the filter, interface or tool of a running capture restarts it.
- **Server groups:** filter the dashboard and run a selection of tasks on
  all members.
- **Run tasks:** on a server or a group, with presets per task group and
  optional per-run parameter overrides.
- **Configuration export / import:** servers, groups, keys, tasks, settings,
  mutes and network preferences as one JSON file.
  - Secrets are included by default.
  - Merge or replace. The import is validated and applied in one transaction,
    with a dry run first.
- **LLM log analysis:**
  - Providers: Anthropic Messages API (default model `claude-opus-5-5`) or
    any OpenAI-compatible endpoint.
  - The API key is never returned. By default only flagged lines are sent.
  - The result is shown in the *Analysis* tab and becomes an issue.
- **Notifications** (0.0.40, `notify.rs`, admins configure them under
  Settings):
  - Channels: email (SMTP: STARTTLS / TLS / none, optional login), webhook
    (JSON POST, optional Authorization header), ntfy (JSON publish, optional
    token), Gotify (application token).
  - Per channel: minimum severity (warning / critical), recovery messages,
    a reminder interval for open issues (5 min – 1 week), quiet hours
    (HH:MM, local time of the Symoi host; may wrap midnight).
  - A notifier loop (30 s) evaluates the status of all enabled servers.
    Muted issues are left out. An issue counts once it was present for
    60 s and stays until it was gone for 60 s (no messages for spikes or
    flapping). After a restart nothing is sent for the first 60 s.
  - Issue identity = category + subject + severity (the message with its
    changing values is not part of it; warning → critical is a new issue).
  - Per channel and server the reported issues are stored: new issues →
    *problem*; none left → *recovery*; unchanged → *reminder* after the
    interval; partly resolved → state update without a message.
  - A failed delivery is logged and retried after 5 minutes. Quiet hours
    hold messages back; what changed is sent afterwards.
  - Saving a channel resets its state: open issues are reported once more
    under the new settings.
  - Secrets (SMTP password, tokens, Authorization header) are never
    returned by the API; a left-out secret keeps the stored value, an empty
    string removes it. Header / address fields reject control characters.
  - Not part of the configuration export (yet).
- **Version display:** the UI shows version and git commit, and warns when
  backend and UI versions differ.

## 9. Security

### 9.1 Accounts, login and roles (0.0.38)

- **Roles:** viewer < operator < admin.

  | Area | viewer | operator | admin |
  |---|:-:|:-:|:-:|
  | Status, servers, results, packages, logs, runs, tasks (read) | ✓ | ✓ | ✓ |
  | Run tasks, groups, "run all" – including maintenance tasks | – | ✓ | ✓ |
  | Mutes | – | ✓ | ✓ |
  | Network analysis (packet capture) | – | ✓ | ✓ |
  | Console / shell (planned) | – | ✓ | ✓ |
  | Change servers, groups, tasks, per-server task assignment, own playbooks | – | – | ✓ |
  | SSH keys, settings changes, LLM settings, config export / import, probe / test connection | – | – | ✓ |
  | Users, audit log | – | – | ✓ |

- **Single permission table:** `auth::access(method, path)` gives the minimum
  access per route: public, login, or role.
  - A unit test parses the router and fails for any route without a
    deliberate level.
  - Unlisted routes require admin.
- **Public:** only `/api/health`, `/api/version` and `/api/auth/login`.
  Everything else needs a session (401 `login_required`). Unknown endpoints
  answer 404.
- **Initial admin:**
  - If no user exists at start, `admin` is created with a random password
    (16 characters from 54, no look-alikes, ~92 bit).
  - It is printed as a banner on stdout (journal, `scripts/run.sh logs`) on
    **every start until it is changed**. For this it is kept in
    `bootstrap_password`, which is cleared at the first change.
- **Forced password change:** the initial password, passwords from user
  creation and admin resets must be changed at the first login. Until then
  every endpoint except `me` / `password` / `logout` answers 403
  `password_change_required`.
- **Passwords:**
  - hashed with argon2id (salted)
  - at least 12 characters, not the user name
  - a change ends the user's other sessions
- **Sessions:**
  - 256-bit random token in the cookie `symoi_session`: `HttpOnly`,
    `SameSite=Strict`, `Path=/`, and `Secure` when
    `backend.cookie_secure` is set or `X-Forwarded-Proto: https`
  - stored server-side as a SHA-256 hash
  - end after 12 h idle, after 7 days at most, at logout, and when the
    user's role or disabled state changes or the password is reset
- **CSRF:** changing requests need a JSON body or the `X-Symoi` header
  (403 `csrf`). Symoi sends no CORS headers.
- **Login backoff:**
  - Counted per user name or client address in a 15-minute window.
  - 5 free failures, then a 15 s wait doubling up to 5 min (429 with
    `Retry-After`).
  - An unknown user name costs the same time as a wrong password.
- **Client address:**
  - Normally the peer address.
  - If the peer is a local or private proxy (Vite, the nginx container), the
    last `X-Forwarded-For` entry is used instead. Earlier entries are ignored
    because the client can forge them.
- **User management (admin):**
  - create (one-time password shown once), change role, enable / disable,
    reset password, delete
  - The last enabled admin cannot be demoted, disabled or deleted. Admins
    cannot disable or delete their own account.
- **Audit log:** login, login failure, logout, password change and reset,
  user created / changed / deleted, and command-line actions – with user,
  address and time.
- **Who ran what:** `task_runs.triggered_by` holds the user who started a run.
- **Command line:**
  - `symoi user list`
  - `symoi user add NAME ROLE`
  - `symoi user reset-password NAME`: recovery; also re-enables the account
  - `symoi user set NAME ROLE`: password from stdin, no forced change; for
    automation and tests

### 9.2 Other security properties

- **Server credentials:**
  - Passwords and private keys are stored in plain text in PostgreSQL.
    Encryption at rest is a possible next step.
  - They are given to Ansible through a 0600 inventory file, never on the
    command line, and never returned by the API.
- **Host key checking** is off by default (`SYMO_HOST_KEY_CHECKING=true`
  enforces it).
- **Own playbooks** allow admins to run any command on the servers and on
  the Symoi host. `custom_playbooks: false` restricts tasks to the built-in
  playbooks.
- **Config export** contains secrets by default (admin only).
- **TLS:** Symoi serves plain HTTP. Use a TLS reverse proxy for access beyond
  the local machine or a trusted network.

## 10. Non-functional requirements

- **Concurrency:**
  - at most `MAX_CONCURRENT_RUNS` (8) playbook runs at a time
  - one run per task × server at a time
  - timeout `RUN_TIMEOUT_SECS` (300 s; upgrade ≥ 1 h)
  - On timeout or shutdown the whole ansible process tree is terminated.
- **Robustness:**
  - Runs interrupted by a restart are marked as failed.
  - Long maintenance steps run as async jobs on the server.
  - The database connection is retried for a minute at start.
- **Compatibility:** old tool versions are supported (column output of lvm,
  fallbacks for PSI, package facts), as are BSD branches for the basic kinds.
- **Network binding:** every service binds to 127.0.0.1 by default.

## 11. Testing

| Suite | Location | What |
|---|---|---|
| Unit (Rust) | `#[cfg(test)]` in each module | status rules, parameter validation, parsing, auth (passwords, tokens, backoff, permission table, CSRF, client address) |
| Playbook | `backend/tests/playbooks.rs` | every playbook run against localhost through the real runner, output validated with the typed structs; stubs in `testenv/stubs/`; native-playbook guard; injection regression test |
| Runner | `backend/tests/runner.rs` | process handling |
| API | `backend/tests/api.rs`, `backend/tests/auth.rs` | CRUD, validation, status flow, login / roles / sessions / users against a throw-away database |
| Frontend unit | `frontend/src/lib/*.test.ts` (vitest) | formatting, status, params, tabs, selection logic |
| Browser | `frontend/e2e/` (Playwright, headless Chromium) | smoke tests against the running app |
| Scripts | `scripts/lib/test_*.py` | config loader, node helper, systemd installer |
| Change tests | `SYMO_TEST_TARGET` | upgrade / autoremove / cleanup / reboot against a disposable SSH container |

---

## 12. Planning

Status per plan:

| Plan | Status |
|---|---|
| [12.1 User accounts, login and roles](#121-user-accounts-login-and-roles) | done (0.0.38) |
| [12.5 Failed systemd services and disk health](#125-failed-systemd-services-and-disk-health) | done (0.0.39) |
| [12.6 Notifications](#126-notifications) | done (0.0.40) |
| [12.7 Generic task options and run targets](#127-generic-task-options-and-run-targets) | planned |
| [12.8 Plugins: switch features on and off](#128-plugins-switch-features-on-and-off) | planned |
| [12.2 CVE check with a saved severity filter](#122-cve-check-with-a-saved-severity-filter) | done (0.0.41) |
| [12.3 Console button (ssh / mosh)](#123-console-button-ssh--mosh) | done (0.0.42) |
| [12.4 Network devices, LLDP topology, SNMP, MAC trace](#124-network-devices-and-lldp-topology) | devices and SNMP done (0.0.43); switch access SSH / SNMP / both, MAC history and MAC trace done (0.0.44); Lenovo CNOS CLI (hardware, MAC table) done (0.0.45); LLDP collection `net_topology` done (0.0.46); topology graph and discovery crawl done (0.0.47); layered graph layout, LLDP modes, periodic discovery, other CLI platforms planned |

### 12.1 User accounts, login and roles

Specified in § 9.1.

**Decisions:**
- Operators may run every task, including maintenance.
- Operators get console access.
- Viewers see logs; packet capture needs operator.

**Implemented in 0.0.38:**
- backend: auth module, middleware, login / logout / me / password, users,
  audit log, `triggered_by`, the CLI (`scripts/user.sh`), the initial admin
  banner, the config option `cookie_secure`, forwarding headers in nginx and
  Vite
- frontend: login page, forced password change, user menu, return to the
  login when a session ends, buttons by role, Settings → Users / Audit log,
  "By" in the run lists, read-only settings for non-admins
- tests:
  - unit tests (incl. the route coverage)
  - `tests/auth.rs`
  - vitest `lib/auth.test.ts`
  - Playwright `e2e/auth.spec.ts`, with e2e accounts via `scripts/user.sh`
    and cleanup afterwards

### 12.2 CVE check with a saved severity filter

New task kind `vulnerabilities`, one native playbook.

- **Data sources:**
  - **Debian, Ubuntu, Proxmox VE / PBS, Alma, Rocky, RHEL:** OSV.dev
    (`/v1/querybatch`, then `/v1/vulns/{id}`) via the uri module.
    - The requests are made from the Symoi host (`delegate_to: localhost`).
    - This sends the package list to a public service, so it is an opt-in
      setting.
    - `packages.yml` must also collect the source package and version
      (`${source:Package}` / `${source:Version}`), because OSV lists
      Debian / Ubuntu advisories per source package.
  - **Fedora:** `dnf5 -q --assumeno advisory list --security --json` (CVE ids
    from the advisory text); no external service.
  - **FreeBSD / pfSense / OPNsense:** `pkg audit -F --raw=json-compact`.
  - **Gap:** Proxmox's own packages (pve-*, proxmox-*) are in no CVE
    database. They are shown as "not covered".
- **Result per server:** CVE, package, installed version, fixed version,
  severity, summary, link.
  - Severity uses one scale: critical / high / medium / low / unknown.
  - The distribution's rating wins; otherwise the severity is computed from
    the CVSS vector.
- **Saved filter:**
  - minimum severity + "only with an available fix"
  - a global setting, overridable per task, stored in the database
  - controls both the list and the issues: critical / high with a fix →
    critical; others above the threshold → warning
  - set under Settings → Vulnerabilities; the server's vulnerabilities tab
    can change it
- **Tests:**
  - playbook tests with a stub OSV server and stub dnf / pkg
  - unit tests for the severity mapping and status rules
  - API test for the filter
  - vitest
  - Playwright

**Implemented in 0.0.41** (deviations from the plan above):
- `packages.yml` is unchanged: `vulnerabilities.yml` reads the source
  packages itself (`dpkg-query`), so the package list task stays small.
- OSV: one `querybatch` for all covered source packages, then `/v1/query`
  (full records) only for the affected ones – far fewer requests than one
  detail request per vulnerability id. Opt-in per task (`osv`, default off).
- dnf: `--updates --security --with-cve --assumeno` for dnf and dnf5; the
  backend drops entries the newest installed version already fixes
  (rpm version comparison; install-only kernels were reported forever).
- The severity and CVSS v3 score are computed in the backend
  (`vulns.rs`, `normalize_output`), not in Jinja; Debian DSA / DEBIAN-CVE
  duplicates of one CVE are merged there.
- The filter is a global setting (`vuln_min_severity`,
  `vuln_only_fixable`) plus the task parameters `min_severity` /
  `only_fixable` echoed in the result. The tab's view filter can be saved
  as the global filter by admins.
- Issues are per package (subject = package, mutable on their own).
- Tests: unit tests (CVSS, severity scale, rating vs. CVSS, dedup, rpm
  version comparison, filter, status rules, parameters); playbook tests
  with stub dpkg-query / dnf / dnf5 / rpm / pkg and a stub OSV server
  (incl. the templating regression test); API test for the filter; vitest
  `lib/vulns.test.ts`; Playwright for the tab and the settings.

### 12.3 Console button (ssh / mosh)

Done in 0.0.42 (`console.rs`, `api/console.rs`, `ConsolePage.tsx`). Details
beyond the plan: the WebSocket checks the `Origin` against the host; at most
32 sessions at once; idle timeout 30 minutes; the session's SSH key lives in
a 0700 temporary directory; host and user names are checked so they cannot
become ssh options. The console opens in a new browser tab.

- **What:** a *Console* button on every server opens a terminal in the
  browser (xterm.js ↔ WebSocket ↔ backend pty running `ssh` or `mosh`).
  - It is not a task, so the native-playbook rule does not apply.
  - The Vite proxy already forwards WebSockets (`ws: true`).
- **mosh** only when installed on the Symoi host and on the server (the
  packages task shows it); otherwise ssh.
- **Credentials** come from the inventory:
  - SSH key, or the stored password via `sshpass` (never on the command line)
  - host key checking as configured
  - optionally `sudo -i` when become is configured
- **Access:** operator and admin, via `/api/console/...` (already operator in
  the permission table).
- **Audit:** every session goes into the audit log (who, server, address,
  start / end). Idle sessions time out.
- **Tests:**
  - backend test opening a session against the local test target
  - access denied for viewers
  - Playwright test typing `echo` into the console

### 12.4 Network devices and LLDP topology

Goal: monitor switches (and later Wi-Fi access points) next to servers.
Lenovo and FS switches come first. The architecture is open for further
vendors and models.

**Implemented in 0.0.46 (LLDP collection):**
- The kind **`net_topology`** (`net_topology.yml`, every 15 min, switch
  with SSH, Lenovo CNOS first): LLDP neighbors per port (neighbor device
  id, local and neighbor port, hold-time, capabilities) from
  `show lldp neighbors`, read-only like `net_info`. LLDP disabled on the
  switch is not an error (`lldp_enabled: false`) but a warning with no
  links. Device tab *Topology* (server page) shows the neighbors.
  Status category `topology`: LLDP off → warning, not available →
  warning. The dialog / crawl / graph below build on this data.

**Implemented in 0.0.43 (devices and SNMP):**
- `servers.device_type` (`server` / `switch`), `servers.platform` (`''` =
  detect, `fs_fsos`, `lenovo_cnos`, `lenovo_enos`, `generic`) and
  `servers.snmp` (JSONB, NULL = off). The UI says *Devices* (sidebar, page,
  dialog), with a type column and filter; table and API stay `servers`.
- SNMP **v1, v2c and v3** per device (v3: noAuthNoPriv / authNoPriv /
  authPriv, MD5 / SHA / SHA-224…512, DES / AES / AES-192 / AES-256), plus a
  **global default community** (Settings → SNMP, admins, setting key
  `snmp_default`) used by v1 / v2c devices without their own. Secrets are
  never returned; omitted = keep, `""` = remove.
- Capabilities are derived: switches `["switch", "snmp"]`, servers with
  SNMP get `snmp` in addition. Switches run only kinds that require one of
  their capabilities – so far the new kind **`snmp`** (`snmp.yml`, every
  5 min): SNMPv2-MIB system group and IF-MIB ifTable / ifXTable from the
  Symoi host with the net-snmp tools (`snmpget`, `snmpbulkwalk`, v1:
  `snmpwalk`). The credentials go into a private `snmp.conf`
  (`SNMPCONFPATH`) written by `ansible.rs`, never onto a command line.
  `community.general.snmp_facts` was not used (needs pysnmp, no ifXTable
  counters).
- Vendor from sysObjectID (FS 52642, Lenovo 19046, IBM / BNT 26543, …);
  model, OS version and platform from sysDescr (best effort until recorded
  outputs of the real switches are available).
- Status: no SNMP response critical for switches (warning for servers);
  task parameter `watch_ports` (ports that must be up → warning).
- Test connection of a switch: one SNMP query. Switches have no console
  yet (CLI drivers follow) and their detail page shows the tabs SNMP,
  Tasks and Task runs.

**Implemented in 0.0.44 (switch access: SSH, SNMP or both):**
- A switch has SSH access when a user is set (empty user = no SSH), SNMP
  access when SNMP is enabled; at least one is required (400 otherwise).
  Password authentication needs a password, like servers; no sudo.
- Derived capability `ssh` for switches with a user (no kind requires it yet;
  the CLI drivers will).
- Test connection checks every configured access: `ssh_login.yml` (raw
  `show version`, exit code ignored, fresh connection) and the SNMP query.
- Console for switches with SSH: plain ssh only (no mosh, no root shell);
  without SSH the console API answers 400.
- Config export / import: no password warning for switches without SSH.
- Test target: `make target` runs snmpd (v1 / v2c community `symoi-test`,
  v3 user `symoiv3`) on udp 127.0.0.1:1161.

**Devices instead of servers**
- The sidebar entry *Servers* becomes **Devices**. It lists every device, with
  a type column and filter.
- A device has a `device_type`: `server` (today's servers), `switch`,
  `access_point`, later `firewall`, `router`.
- A device also has a `platform` that selects the driver:
  - `linux` / `bsd`: today's servers
  - `lenovo_cnos`, `lenovo_enos`, `fs_fsos`, …
- The database table and API stay `servers` (no breaking change). New columns
  `device_type` and `platform`; the UI and docs say "device".
- Task kinds declare which device types they apply to. Today's kinds apply to
  `server` only. This matters because network devices have no Python, so
  `os_info` and the other server playbooks must never run on them.
- Status, mutes, groups, task targets and runs work the same for every device
  type.

**Driver architecture (native playbooks, per platform)**
- **Connection:** `ansible.netcommon.network_cli` over SSH, with
  `ansible_network_os` taken from the platform. Commands run on the Symoi
  host; the switch needs no Python.
  - Credentials and the enable password reuse the existing fields: user,
    password or key, and the become password as the enable secret.
- **One include directory per platform:** `ansible/playbooks/includes/net/<platform>/`
  holds:
  - `facts.yml`
  - `ports.yml`
  - `lldp.yml`
  - `lldp_enable.yml`

  Each file runs the vendor's CLI commands and parses them in Jinja (or
  `ansible.utils.cli_parse` with TTP/TextFSM templates in
  `ansible/templates/net/<platform>/`). Each one returns the **normalized
  structure** described below.
- **Generic task playbooks:** `net_info.yml`, `net_ports.yml` and
  `net_topology.yml` include the platform's file
  (`includes/net/{{ symo_platform }}/…`).
  - A new vendor or model = a new include directory + parser templates +
    fixtures. Nothing in the backend changes.
  - A platform without an include fails with "platform X does not support Y".
- **Platforms in scope:**
  - **Lenovo CNOS** (ThinkSystem NE2572, NE0152T – CNOS 10.10.8.0 in use;
    G8272 when converted to CNOS):
    `community.network` has `cnos` cliconf/terminal plugins and
    `cnos_command` / `cnos_facts`.
  - **Lenovo ENOS** (RackSwitch G8272 with its original firmware, Flex
    System): `enos` plugins and
    `enos_command` / `enos_facts`.
  - **FS (FSOS):** the CLI is Cisco-IOS-like. Ansible has no FS plugin, so
    this needs `ansible_network_os` set to a compatible terminal (to be
    tested), or a small cliconf/terminal plugin in `ansible/plugins/`.
    Some FS models run other systems (PicOS, …); these become separate
    platforms.
- **Platform detection:** *Probe capabilities* logs in, reads `show version`
  and sets device type and platform.

**Collected data (normalized, same for every vendor)**

| Kind | Content |
|---|---|
| `net_info` | vendor, model, serial number, firmware / OS version, uptime, management address, CPU / memory, temperature, fans, power supplies, LLDP state |
| `net_ports` | per port: name, description, admin / oper state, speed, duplex, MTU, access / trunk VLANs, PoE (state, watts), error / discard counters (rates between runs), transceiver (type, DOM values if available), err-disabled / STP blocked |
| `net_topology` | LLDP: global state, per port the neighbor (chassis id, system name, port id / description, management addresses, capabilities, system description) |

**Status rules**
- critical:
  - fan or power supply failure
  - temperature critical
  - err-disabled port
  - an uplink that is part of the topology (an LLDP link) going down
- warning:
  - rising error / discard rate
  - half duplex
  - speed below the neighbor's speed
  - LLDP off
  - PoE budget almost used
  - CPU or memory above the thresholds

**Implemented in 0.0.47 (topology graph and discovery, planned):**
- `net_topology.yml` also parses `show lldp neighbors detail`: chassis id,
  management addresses and system description per neighbor, plus the
  device name from `show version` (the device's identity in the graph).
- **`GET /api/topology`** (viewer): `{nodes, edges}` built from the latest
  LLDP result of every enabled device. A neighbor matches a device by its
  LLDP system name or its announced management address; everything else is
  an unmanaged node. Seen from both sides = one edge with both ports,
  one-sided = dashed.
- **Network → Topology**: the graph as an SVG (devices colored by status,
  click opens the device page; unmanaged nodes as outlined squares; hover
  highlights a node's links). A simple ellipse layout first – elkjs /
  cytoscape with drag & drop and saved positions still planned.
- **Network → Discover** (operator) and the crawl: `POST
  /api/topology/discover` with `seeds`, `max_depth` (1–10, default 5),
  `allowed_networks` (default: the /24 of every seed address) and
  `timeout_secs` (5–120, default 30). Every hop runs the native
  `net_topology.yml` on the new hosts (read-only `show` commands); the
  backend orchestrates the hops – instead of `add_host` inside one
  playbook, one playbook run per hop (same Ansible-only rule, easier to
  test and to limit). Neighbors are logged in to with the credentials of
  the device they were found on; only addresses inside the allowed
  networks are contacted.
- **Report** (stored, latest only; `GET /api/topology/discovery`): found
  devices with platform and login state, unmanaged hosts with a reason
  (no management address / outside the networks / login failed) and the
  links seen. **Nothing is added automatically**: every unknown device has
  an *Add as device* button (address and platform prefilled, credentials
  chosen by the user) – `auto_add` is not implemented.
- Still open from the plan below: live progress in the dialog, saving a
  run as a periodic task, the LLDP modes (report only so far – the crawl
  never changes a switch configuration), `lldp_enable.yml`, servers with
  `lldpd`, Wi-Fi access points.

**Topology discovery mode**
- Discovery is its own **mode**, not only a periodic task: reachable as
  **Network → Discover** in the sidebar and via *Network → Topology →
  Discover*; both open the discovery dialog. A run in this mode crawls
  the network from seed switches, shows the progress live (devices queried,
  found, skipped, failed) and ends with a discovery report. The same run can
  be saved as a periodic `net_topology` task with the same settings.
- **Settings of the dialog** (stored per run and in the report; they are the
  `net_topology` parameters, described as OptionSpecs per § 12.7):
  | Option | Type | Default | Meaning |
  |---|---|---|---|
  | `seeds` | device list | – (required) | managed switches the crawl starts from |
  | `lldp_mode` | choice `report` / `temporary` / `permanent` | – (asked every run) | see *LLDP is required* below |
  | `auto_add` | flag | off | **add discovered LLDP hosts automatically** as devices |
  | `max_depth` | integer 1–10 | 5 | hops away from the seeds |
  | `allowed_networks` | CIDR list | the seeds' management networks | only addresses inside are contacted |
  | `timeout` | seconds 5–120 | 30 | per device |
- **LLDP is required (decided):** the topology needs LLDP on the switches.
  The dialog says so before a discovery starts (also the empty Topology page:
  "Topology discovery needs LLDP on the switches. Symoi can enable it for
  you."). The user decides:
  - **report only** – nothing is changed; switches without LLDP are listed
    as "LLDP off" (warning) and have no links
  - **enable temporarily** – LLDP is turned on in the running config only;
    it is lost at the next reboot of the switch (the result says so)
  - **enable permanently** – LLDP is turned on and the running config is
    saved to the startup config (`write memory` / `copy running-config
    startup-config` per platform)

  It is done through the platform's `lldp_enable.yml`; every change (device,
  command, mode) is listed in the report and the audit log. Enabling happens
  globally and on the ports that are up.
- **Crawl:** for each LLDP neighbor that has a management address and a
  supported platform (recognized from its system description), Symoi tries
  to log in **with the credentials of the device it was found on**. If that
  works, the neighbor's LLDP neighbors are queried in turn.
  - This stays native Ansible: one play per hop, with neighbors added via
    `add_host`.
  - `max_depth`, `allowed_networks` and `timeout` (table above) limit it;
    nothing outside the allowed networks is contacted.
- **Discovered LLDP hosts (decided: selectable flag `auto_add`):**
  - **`auto_add` on:** every discovered host Symoi could log in to is added
    as a device right away: name = LLDP system name (made unique), address =
    LLDP management address, `device_type` / `platform` from the system
    description, the credential that worked, and the default tasks of its
    type. They are put into the server group *Discovered* so they are easy
    to review, and each addition is listed in the report and the audit log
    (`device_discovered_added`). Hosts already known (same management
    address or chassis id) are never added twice.
  - **`auto_add` off (default):** they are only listed in the report and
    under Devices → *Discovered*, with one click to add each one (or all).
  - Hosts that could not be logged in to (servers without lldpd, phones,
    access points, unknown vendors) are never added automatically; they
    stay in the graph as **unmanaged nodes** with their LLDP information and
    can be added by hand with credentials.
  - Periodic runs with `auto_add` add new hosts as they appear; removed
    hosts are not deleted automatically (they show as *not seen since …*).
- **Servers in the graph:** servers with `lldpd` (`lldpctl -f json`, a small
  server task) report their own side. This links servers to switch ports.
  Otherwise they are matched by the system name or address the switch sees.

**Topology graph**
- **Sidebar:** the *Network* section gets two new entries next to *MAC
  trace* and *Network Analysis*: **Topology** (the graph page) and
  **Discover** (opens the discovery dialog directly; same page as
  *Network → Topology → Discover*). *Discover* is hidden from viewers (they
  cannot run a discovery).
- **Data:** links come from LLDP in both directions. A ↔ B is one edge,
  labelled with the ports on both sides plus speed. Links seen from only
  one side are dashed.
- **Nodes:** devices colored by status, with a type icon (switch, server,
  AP, unmanaged). Clicking a node opens the device page. Devices added by
  `auto_add` carry a *discovered* badge until an admin reviews them;
  unmanaged nodes offer *Add as device*.
- **Interaction:** zoom and pan, automatic layered layout (elkjs, or
  cytoscape.js with a hierarchical layout). Positions can be dragged and
  are saved. Filter by group, highlight a device's neighbors, search, and
  export as PNG / SVG.
- **API:** `GET /api/topology` returns `{nodes, edges}` built from the
  latest LLDP results of all devices.
- **Access:**
  - viewers see the graph
  - operators run the discovery (it may change the LLDP configuration)
  - admins add discovered devices; the `auto_add` flag creates devices, so
    only admins can turn it on (for operators it is shown but disabled, and
    the API refuses it)

**Wi-Fi access points (prepared, later)**
- device type `access_point`
- shown as unmanaged LLDP neighbors until a platform driver exists (e.g.
  UniFi, Aruba Instant On, OpenWrt)
- metrics to add then: clients, radios, channel use

**Console:** the planned console button (12.3) also works for switches (ssh
to the CLI).

**SNMP as an option (decided)**
- Every switch can be polled over **SNMP** in addition to (or instead of)
  the CLI. Per device: `snmp_version` (`2c` / `3`), community (v2c) or
  user + auth / priv protocol and passwords (v3) – stored like the other
  secrets, never returned by the API.
- Collection: native playbooks with `community.general.snmp_facts` and
  `snmpbulkwalk` (net-snmp on the Symoi host, `delegate_to: localhost`),
  parsed in Jinja into the same normalized structures as the CLI drivers.
  Standard MIBs, so it works for most vendors without a driver:
  SNMPv2-MIB (sysDescr, sysName, sysUpTime), ENTITY-MIB (model, serial,
  firmware), IF-MIB (ifXTable: state, speed, alias, 64-bit counters),
  EtherLike-MIB (duplex), LLDP-MIB (neighbors), Q-BRIDGE-MIB / BRIDGE-MIB
  (MAC table, VLANs), POWER-ETHERNET-MIB (PoE), ENTITY-SENSOR-MIB
  (temperature, fans) where available.
- A device's `collection` setting chooses `cli`, `snmp` or `snmp+cli`
  (counters and MAC table via SNMP; LLDP enabling and details via CLI).
  SNMP never changes the configuration (read-only community / user).
- *Probe capabilities* tries SNMP (sysObjectID → vendor / platform) when
  SSH is not configured.

**MAC address table history (decided)**
- New task kind `net_mac_table` (periodic, default every 15 min) reads the
  MAC address table of every switch (CLI `show mac address-table` per
  platform, or Q-BRIDGE-MIB `dot1qTpFdbPort` / BRIDGE-MIB via SNMP): MAC,
  VLAN, port, type (dynamic / static).
- Stored with timestamps in a dedicated table instead of `results` (large,
  queried by MAC):
  `mac_sightings (mac MACADDR, device_id, port, vlan, first_seen, last_seen)`
  – one row per stay of a (mac, device, port, vlan) combination: a run that
  sees it again only moves `last_seen`; a new port or VLAN opens a new row.
  Indexes on `mac` and `(device_id, last_seen)`.
- Ports that are LLDP links to another managed switch are flagged, so the
  trace can tell the **edge port** (where the device is plugged in) from
  ports where the MAC is only seen in transit.
- Retention: `mac_retention_days` (default 90), independent of the result
  retention.
- Optional enrichment: vendor from the OUI (offline IEEE list shipped with
  Symoi), IP address from ARP / neighbor tables of firewalls and servers
  (`ip neigh`, `arp -an`) when available.

**MAC trace (decided)** – new page **Network → MAC trace**
- Input: a MAC address in any common notation (`aa:bb:cc:dd:ee:ff`,
  `aa-bb-…`, `aabb.ccdd.eeff`, without separators, any case), or a prefix /
  OUI to list all matches.
- Result: where the MAC **is** seen now (latest run) and **was** seen:
  switch, port (with description), VLAN, first and last seen, and edge port
  vs. uplink. Edge ports first, then a timeline of the stays. Known IP
  address and vendor when available; links to the device and port.
- API: `GET /api/mac-trace?mac=…` → `{mac, vendor, current: Sighting[],
  history: Sighting[]}`; viewers may use it.
- Tests: unit tests for MAC normalization and stay merging, playbook tests
  with recorded MAC tables (CLI output and SNMP walk fixtures), an API test,
  vitest, Playwright for the page.

**Implemented in 0.0.44 (MAC history and MAC trace, over SNMP):**
- Task kind `mac_table` ("MAC address table (SNMP)", `requires: snmp`,
  every 15 min): `mac_table.yml` walks Q-BRIDGE-MIB `dot1qTpFdbPort` /
  `dot1qTpFdbStatus` (FDB id → VLAN via `dot1qVlanFdbId`), else BRIDGE-MIB
  `dot1dTpFdbPort` / `dot1dTpFdbStatus`, `dot1dBasePortIfIndex`, `ifName` and
  the ARP table `ipNetToMediaPhysAddress` (`-Ox`). Own MACs (status self),
  invalid entries, bridge port 0 and multicast MACs are left out. The CLI
  variant (`show mac address-table`) follows with the CLI drivers.
- Storage (migration `0013_mac_history.sql`): `mac_sightings (mac, server_id,
  port, if_index, vlan, first_seen, last_seen)`, unique per (mac, device,
  port, vlan) – a MAC that comes back to a port it used before extends that
  row (no separate stays per return) – and `mac_ips (mac, ip, server_id,
  first_seen, last_seen)` from the ARP tables. `last_seen` = collected_at of
  the run; "current" = seen by the device's latest successful run.
- Retention: setting `mac_retention_days` (default 90, 1–3650), independent
  of `retention_days`.
- Edge port: until LLDP links exist, the **access port** is the current
  sighting whose port has the fewest MAC addresses (uplinks carry many);
  the LLDP flag replaces / refines this with the topology.
- API: `GET /api/mac-trace?q=` (viewers; MAC in any notation, 4–11 hex
  digits as a part, or an IPv4 address via the ARP tables; at most 50 MACs)
  → per MAC: sightings (access port first), IPs, owners (interfaces of
  Symoi devices with that MAC, from the SNMP task); `GET
  /api/servers/:id/mac-history` (all sightings of one device).
- UI: page **Network → MAC trace** (also for viewers), tab **MAC table** on
  switches and devices with SNMP (current / gone entries, MACs per port,
  ARP table, links to the trace).
- Not yet: OUI vendor names (offline IEEE list).
- Test target: the snmpd of `make target` serves a fake forwarding table
  (`testenv/fake-bridge.py`, snmpd `pass`).

**Implemented in 0.0.45 (Lenovo CNOS over the CLI, recorded from a real
NE0152T with CNOS 10.10.8.0):**
- **Transport (decided while implementing):** the `raw` module over the
  normal SSH connection instead of `network_cli` + `cnos_command`. CNOS
  runs a single command per SSH exec without paging, so no extra
  collections, terminal plugins or `ansible_network_os` are needed. Only
  read-only `show` commands are sent. Ansible doubles backslashes in string
  literals inside `{{ }}`, so all regexes of these playbooks live in
  `{% set %}` statements.
- Task kind `net_info` ("Switch hardware and firmware (SSH)", `requires:
  ssh`, i.e. switches with a user): `show version` (model, description,
  OS / bootloader version, device name, CPU, memory, uptime, last reset;
  also the platform check), `show inventory` (MTM, serials; the placeholder
  chassis serial `00000000000` is dropped), `show env fan detail`, `show env
  power`, `show env temperature`, `show interface status` (fixed columns,
  descriptions with spaces). Not CNOS → "platform not supported" (warning).
- Status (category `hardware`, mutable per PSU / fan / sensor): power supply
  not "Normal ON" → critical; fan with 0 RPM → warning; temperature state
  "Warning" → warning, other non-OK states → critical. A switch's SNMP
  failure is only a warning when the CLI answers.
- `mac_table` gets a CLI path (`requires: snmp | ssh`, parameter
  `mac_source` auto / snmp / cli; auto = SNMP when configured and answering,
  else the CLI): `show mac address-table` and `show ip arp vrf all`
  (MAC notations `xxxx.xxxx.xxxx`, `xx:xx:…`, `xx-xx-…`); entries have no
  ifIndex; source `cli`.
- UI: tab **Hardware** on switches with SSH (facts, PSUs, fans,
  temperatures, ports); a switch's tabs follow its access (SSH: Hardware,
  MAC table; SNMP: SNMP, MAC table); the switch header shows the model.
- Tests: fixtures `testenv/stubs/fixtures/cnos/` (anonymized recording) and
  a stub `show` command (`testenv/stubs/cnos/show`, playbooks prefix the
  commands with `symo_cli_dir` in tests); `cnos_playbooks_real_switch` runs
  both playbooks read-only against a real switch (`SYMO_TEST_CNOS`).
- Still open: recordings of an NE2572 (same CNOS, expected to work) and of
  the G8272 / FS switches; LLDP via the CLI (`show lldp neighbors` works on
  the NE0152T) for the topology.

**Dependencies:** `ansible.netcommon`, `ansible.utils`, `community.network`
(already installed here), `ansible-pylibssh` or `paramiko`. To be added to
`requirements.txt` / `install-deps.sh`.

**Tests**
- Parser tests per platform with recorded CLI output (fixtures in
  `testenv/net/<platform>/`), run through the real include files with a
  `connection: local` stub.
- A simulated switch for end-to-end playbook tests: an SSH container with a
  fake CLI that answers `show …` from the fixtures, with prompt and enable
  mode, including LLDP neighbors pointing at a second simulated switch to
  test the crawl.
- Unit tests for the status rules and the graph building (dedupe,
  one-sided links); an API test for `/api/topology`.
- vitest for the graph data mapping; Playwright for the topology page and
  the renamed Devices page.

**Open questions**
1. Which models and firmware exactly?
   - ~~Lenovo~~ – answered: **ThinkSystem NE2572** and **NE0152T** with
     CNOS 10.10.8.0 (platform `lenovo_cnos`), and **RackSwitch G8272**.
     The G8272 ships with ENOS and can be converted to CNOS; *Probe
     capabilities* tells them apart from `show version` and picks
     `lenovo_enos` or `lenovo_cnos`. CNOS is implemented first (two of
     three models); recorded outputs of `show version`, `show interface
     brief`, `show lldp neighbors detail`, `show mac address-table` and
     `show running-config | section lldp` from one NE2572 and the G8272 are
     still needed for the parsers and fixtures.
   - ~~FS~~ – answered: **S3900** and **S5850** (platform `fs_fsos`); the
     OS versions are still open.
   - Recorded `show version`, `show interface status` and
     `show lldp neighbors detail` outputs, or test access, are needed for the
     parsers.
2. ~~LLDP enabling~~ – decided: the user chooses report / temporary /
   permanent per run (see above).
3. ~~Add discovered devices automatically~~ – decided: a selectable flag
   `auto_add` in the topology discovery mode (default off; see above).
4. ~~SNMP~~ – decided: SNMP is an option per device. Which version and
   credentials (v2c community / v3 user) are used in the network?

### 12.5 Failed systemd services and disk health

**Implemented in 0.0.39:** the task kinds `services` (`services.yml`: failed
units, required services, ignore patterns) and `disk_health` (`disk_health.yml`:
smartctl JSON, `/proc/mdstat`, `zpool list`; temperature thresholds as task
parameters), their status rules (§ status in `docs/API.md`), the tabs
"Services" and "Disk health", stubs `testenv/stubs/{systemctl,smartctl,zpool}`
and the mdstat fixture, playbook tests (stub and localhost), the
templating regression test for unit descriptions, unit tests of the status
rules and the parameter validation, vitest `lib/diskHealth.test.ts`.

### 12.6 Notifications

Specified in § 8 (Notifications).

**Implemented in 0.0.40:**
- backend: migration `0011_notifications.sql`, `notify.rs` (channels,
  validation, secret handling, debounce, decisions, messages, delivery via
  reqwest / lettre, notifier loop), `api/notifications.rs` (admin only,
  audit log entries), log retention
- frontend: Settings → Notifications (channels, test button, delivery log)
- tests:
  - unit tests: validation, secrets, quiet hours, debounce, decisions,
    message texts, delivery to local fake HTTP and SMTP servers
  - `tests/notifications.rs`: CRUD, secrets, access, test endpoint, the
    notifier end-to-end (problem, no repeat, quiet hours, recovery, mutes,
    retry after a failure, reset on update)
  - vitest `lib/notifications.test.ts`
  - Playwright `e2e/notifications.spec.ts`

### 12.7 Generic task options and run targets

**Goal:** every task – built-in kinds and own playbooks – describes its
options in one schema: data type, help text, an example of the expected
input, and the checks (regex, range, choices). The UI builds the "Run with
options" dialog, the task editor and the per-run overrides from it and
checks the input while the user types; the backend checks again
(authoritative). Plus one server / group dropdown when running a task from
the Tasks page.

**Today:** `ParamSpec {key, label, type (string | number | boolean |
string_list), default, help}`; the real checks are hand-written in
`kinds.rs::validate_value`, invisible to the UI. Own playbooks have no
declared options.

**Option schema (`OptionSpec`)** – one JSON shape, served by
`GET /api/task-kinds` and per own playbook:

| Field | Meaning |
|---|---|
| `key` | variable name in the playbook; `^[a-z][a-z0-9_]{0,63}$`, never `ansible_*` / `symo_*` |
| `label` | short label |
| `type` | `string`, `text` (multi-line), `integer`, `number`, `boolean`, `enum`, `multi_enum`, `string_list`, `duration` (seconds; UI accepts "15m", "2h"), `size` (bytes; UI accepts "10G"), `time` (HH:MM), `cidr`, `host`, `path`, `secret` |
| `help` | explanation under the field (markdown subset: code, links) |
| `example` | a valid example value: placeholder and part of the error text ("e.g. `nginx.service`") |
| `default` | used when the field is empty; `null` = no value |
| `required` | must be set |
| `pattern` | regex every value (every list item) must match in full; the subset both ECMAScript and the Rust `regex` crate understand (no look-around, no back-references) – a unit test compiles every built-in pattern in both dialects |
| `pattern_hint` | human text for a mismatch ("letters, digits, `-` and `_`") |
| `min` / `max` | numbers, durations, sizes: range; strings: length; lists: item count |
| `options` | `enum` / `multi_enum`: `[{value, label, help?}]` |
| `item` | `string_list`: checks for every item (`pattern`, `pattern_hint`, `min` / `max` length) |
| `depends_on` | `{key, equals}` – only shown / checked when another option has that value |
| `changes_server` | this option makes the run change the server (shown with a warning) |
| `group` | section title in long forms ("Thresholds", "Advanced") |

Type semantics (shared by backend and UI): input is coerced first (trim,
"15m" → 900, "10G" → 10737418240, "yes"/"no" → boolean, comma or
new-line separated lists), then checked: required → type → options →
pattern → min / max → depends_on. Every error names the field, the rule and
the example.

- **Built-in kinds:** `ParamSpec` becomes `OptionSpec`. The regexes and
  ranges now buried in `validate_value` move into the specs, so the UI can
  show and apply them. `sanitize_params` validates generically from the
  spec; checks a schema cannot express stay as a small per-kind hook.
- **Own playbooks:** options are declared in the playbook itself, in a play
  variable the backend reads when the playbook is saved (no extra file):

  ```yaml
  - hosts: all
    vars:
      symoi_options:
        - key: service
          label: Service
          type: string
          pattern: '^[A-Za-z0-9@._-]+$'
          pattern_hint: a systemd unit name
          example: nginx.service
          required: true
          help: The unit to restart.
  ```

  The declaration is validated on save (known fields, valid regex, the
  default passes its own checks); an invalid one rejects the playbook with
  the reason. Values reach the playbook via `vars.json` as today and stay
  data (the existing no-templating rule).
- **Frontend:** one `OptionForm` component renders every type (inputs,
  selects, chips for lists, duration / size with unit parsing), validates
  with the same rules (`lib/options.ts`) and shows help, example and the
  error next to the field. Used by the task editor, "Run with options",
  group run presets and per-run overrides.
- **Secrets** (`type: secret`) are never returned and never appear in run
  output (`no_log` on tasks using them; a test checks the built-in kinds).

**Run targets from the Tasks page**
- The run button of a task opens a dialog with a searchable multi-select
  **target dropdown**: "All assigned servers" (today), single **servers**
  and **groups** (with member count; groups expand to their members).
  Disabled servers and servers that do not support the kind are greyed out
  with the reason.
- The same dialog holds the option form, so one run can use custom values
  on a chosen set of servers.
- API: `POST /api/tasks/{id}/run {server_ids?: number[], group_ids?:
  number[], overrides?: {...}}` (today: one `server_id`, kept for
  compatibility). The union of servers and group members, minus
  unsupported / disabled ones, is queued; the answer is `{queued, skipped:
  [{server_id, reason}]}`. Choosing servers outside the task's own targets
  is allowed for a one-off run (the task's targets do not change).
- Tasks that change servers keep the confirmation step listing every chosen
  server.

**Tests:** unit tests for coercion and checks of every type and for the
regex subset; a test that every built-in spec has help and an example and
that defaults and examples pass their own checks; parsing of own-playbook
declarations (valid / invalid); API tests for run targets (servers, groups,
unsupported → skipped) and option errors; vitest for `lib/options.ts`;
Playwright for the run dialog (choose a group, enter an invalid value →
error shown, fix it → queued).

### 12.8 Plugins: switch features on and off

**Goal:** task kinds, capabilities, tabs and status rules are grouped into
**plugins**. An admin enables only the plugins in use. Example: without
Proxmox VE, the *Proxmox VE* plugin is off, so its tasks are not seeded or
scheduled, its tab, tiles and settings are hidden, and the capability is
not probed.

**Plugins (first cut)**

| Plugin | Task kinds | Capabilities | UI |
|---|---|---|---|
| `core` (always on) | `ping`, `os_info`, `cpu`, `memory`, `io_pressure`, `disk`, `network`, `disk_io`, `net_io`, `packages`, `updates`, `logs`, `services`, maintenance (`upgrade`, `autoremove`, `cleanup`, `reboot`, `release_upgrade`) | `linux`, `bsd` | overview, health tabs, updates, logs, services |
| `disk_health` | `disk_health` | – | Disk health tab |
| `vulnerabilities` | `vulnerabilities` | – | Vulnerabilities tab, filter in Settings |
| `containers` | `containers` | `docker`, `podman` | Containers tab |
| `virtualization` | `libvirt`, `lxc` | `libvirt`, `lxc` | VMs / LXC tabs |
| `lvm` | `lvm` | `lvm` | LVM tab |
| `proxmox_ve` | `proxmox`, `backup_coverage` | `proxmox` | Proxmox VE tab |
| `proxmox_backup` | `pbs` | `pbs` | Backup Server tab |
| `firewalls` | `pfsense`, `opnsense` | `pfsense`, `opnsense` | Firewall tab |
| `webservers` | `webserver` | `apache`, `nginx` | Web server tab |
| `llm_analysis` | `log_analysis` | – | Analysis tab, LLM settings |
| `network_analysis` | – (live capture) | – | Network → Network Analysis |
| `notifications` | – | – | Settings → Notifications |
| `console` | – | – | Console button |
| `network_devices` (12.4) | `net_info`, `net_ports`, `net_topology`, `net_mac_table` | `switch`, platforms | Topology, MAC trace, Devices filter |
| `custom_playbooks` | own playbooks | – | playbook editor (today the config flag `custom_playbooks`) |

Plugins can depend on others (`proxmox_backup` coverage needs
`proxmox_ve` for `backup_coverage`; `network_devices` needs nothing).

**Declaration (backend, single source):** a static registry
`plugins.rs` – `Plugin {id, label, description, kinds, capabilities,
depends_on, default_enabled}`; every `TaskKind` belongs to exactly one
plugin (a unit test checks that). Later, a plugin can also be a directory
`ansible/plugins/<id>/` with playbooks, a manifest (`plugin.yaml`: id,
label, kinds with their option specs from 12.7, capability probes) and an
optional UI tab definition rendered generically (tables / key-values from
the result JSON) – the step towards third-party plugins without a
backend build.

**Behavior when a plugin is off**
- its kinds are not seeded and not scheduled; existing tasks of the kind
  stay in the database but are shown as "plugin disabled" and cannot be
  run (API: 409 with the reason)
- its status rules are skipped (no issues from old results); its results
  are kept (retention removes them over time) and come back when the
  plugin is enabled again
- its capabilities are not probed; its tabs, overview tiles, settings
  sections and sidebar entries are hidden; its API routes answer 404
  `plugin_disabled`
- turning a plugin on seeds its default tasks (like `seed_default_tasks`
  today) and starts probing its capabilities on the next `os_info` run

**Settings → Plugins (admin):** a list with label, description, the task
kinds and capabilities it brings, how many servers have its capability,
and a switch. Disabling asks for confirmation and names the tasks that
stop. Stored in the `settings` table (`plugins: {id: bool}`); defaults: all
on for existing installations (no change on upgrade), first-run wizard
suggestion based on the detected capabilities ("no Proxmox found – turn
off Proxmox VE?").

**API:** `GET /api/plugins` → `[{id, label, description, enabled,
kinds, capabilities, depends_on, servers_with_capability}]` (viewers: the
UI needs it to hide things); `PUT /api/plugins/{id} {enabled}` (admin,
audit-logged). `/api/version` → `features.plugins` lists the enabled ids.
The frontend gets them once (with `me`) and hides tabs / routes / sidebar
entries through one `usePlugin(id)` hook.

**Config export / import:** the plugin switches are part of the general
settings.

**Tests:** unit tests (every kind in exactly one plugin, dependencies
resolvable, disabled plugins skip seeding / scheduling / status rules);
API tests (list, toggle, audit, 409 on running a disabled kind, 404 on a
disabled plugin's routes); vitest for the tab / sidebar filtering;
Playwright (disable *Proxmox VE* → its tab and settings disappear,
enable again → back).

