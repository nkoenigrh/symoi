# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Symoi monitors Linux servers (and pfSense / OPNsense) over SSH with Ansible. A Rust backend stores the results in PostgreSQL and a React UI shows a green / yellow / red status per server. User-facing docs: `README.md`. REST contract (TypeScript types shared by backend and frontend): `docs/API.md`.
Requirements, security model and the planned features (with their status): `SPECIFICATION.md`. Keep its planning section up to date when a plan changes or ships.

## Commands

All scripts read `config.yaml` (untracked; created from `config.example.yaml`) and are wired into the `Makefile`. Run `make` to list the targets. Extra options go into `ARGS`.

```bash
make run                      # DB container (port 55433) + backend :8080 + Vite :5173 (scripts/run.sh start)
systemctl --user restart symoi   # this machine runs it as a systemd user service (scripts/run.sh start)
curl -s localhost:8080/api/health   # {"status":"ok","version":...}
make test                     # all suites (scripts/test.sh all)
make test-config              # python tests of config.py / node.sh / systemd installer
make test-e2e                 # Playwright against the RUNNING app (SYMO_E2E_URL, default :5173)
make lint-playbooks           # ansible --syntax-check of every playbook
```

Backend (from `backend/`):

```bash
cargo test --lib                          # unit tests
cargo test --test playbooks backup_cov    # one playbook test (by name filter); needs ansible-playbook in PATH
cargo test --lib auth::tests::access_rules
```

The API tests (`tests/api.rs`, `tests/auth.rs`) need `TEST_DATABASE_URL` and are skipped without it. The schema of that database is wiped, so use a throw-away database:

```bash
podman exec symoai_db_1 psql -U symo -d postgres -qc "DROP DATABASE IF EXISTS symoi_apitest_tmp" -c "CREATE DATABASE symoi_apitest_tmp"
TEST_DATABASE_URL=postgres://symo:symo@127.0.0.1:55433/symoi_apitest_tmp cargo test --test api
```

Both API test binaries share `tests/common/mod.rs`. It wipes the schema, builds the router and logs in an admin. `call()` sends that session cookie plus the `X-Symoi` header.

Frontend (from `frontend/`): `npx vitest run` (unit tests in `src/lib/*.test.ts`), `npx tsc --noEmit -p .`, `npm run build`. Delete a stray `tsconfig.tsbuildinfo` after a build.

`SYMO_TEST_TARGET=127.0.0.1:2222:symo:symo` enables the tests that change a server; they run against the disposable SSH container started with `make target`. The same container runs snmpd on udp 127.0.0.1:1161 (community `symoi-test`, v3 user `symoiv3`) and serves a fake switch forwarding table (`testenv/fake-bridge.py`) for the MAC table task; `SYMO_TEST_SNMP=127.0.0.1:1161` enables the SNMP tests against it (playbook test, Playwright `switches.spec.ts`). Stub tools for Proxmox / PBS / pfSense / OPNsense / SNMP and a stub CNOS `show` command (recorded NE0152T output) are in `testenv/stubs/`. `SYMO_TEST_CNOS=host:22:user` + `SYMO_TEST_CNOS_PASSWORD` runs the CNOS playbooks read-only against a real switch. Switch CLI playbooks use `raw` (no Python on switches) and keep regexes in `{% set %}` blocks: Ansible doubles backslashes in literals inside `{{ }}`. The playbook tests put them on `PATH` through the `symo_env` variable.

## Architecture

```
React/TS/Tailwind (Vite) ──/api──▶ Rust (Axum + Tokio + sqlx) ──▶ PostgreSQL
                                    │ scheduler (15 s tick) → executor (semaphore, bounded runs)
                                    ▼
                             ansible-playbook ──ssh──▶ servers
```

**Task kinds are the core concept.** Each kind (`backend/src/kinds.rs`, `TaskKind`) is exactly one playbook `ansible/playbooks/<kind>.yml`. The kind declares:
- its group (monitoring / maintenance / analyze)
- `requires` (capabilities such as `linux`, `proxmox`, `pbs`, detected by `os_info.yml`)
- a parameter whitelist (`ParamSpec`, `sanitize_params`; unknown keys and `ansible_*` are rejected)
- the typed output struct (`normalize_output`)

Adding or changing a kind usually touches all of these:
- `kinds.rs`: enum, `as_str`, label, description, group, requires, params, data struct
- the playbook
- `status.rs`: issues and severity from the latest data
- `frontend/src/api/types.ts` + `docs/API.md`
- `frontend/src/lib/tabs.ts`, a tab in `frontend/src/pages/server/`
- a test in `backend/tests/playbooks.rs`

**Playbook contract.**
- Plain Ansible: modules + standard commands, parsed with Jinja.
- The result is one JSON object written to `{{ output_file }}` with `copy` + `delegate_to: localhost`.
- `ansible.rs` creates a private temp dir per run: a 0600 inventory with the password or key path, and `vars.json` with the sanitized parameters.
- Shared variables: `ansible/group_vars/all.yml`. Shared steps: `ansible/playbooks/includes/`.

**Run flow.**
- `scheduler.rs` (due periodic tasks + retention) or an API "run" → `Executor::spawn_by`.
- `executor.rs::run_inner` → `Runner::run_playbook` → `normalize_output` → `results` table.
- Some kinds post-process their results: logs are stored separately, and kinds like Upgrade or Reboot queue follow-up tasks (`refresh`).
- `keeps_result_on_failure`: e.g. the release-upgrade check report is stored even when the run fails.
- `is_internal()` kinds run in the backend instead of Ansible. Only `log_analysis` (LLM, `analysis.rs` / `llm.rs`) does this.

**Status.**
- `status.rs::evaluate` turns the latest result per kind, the thresholds (`settings.rs`) and the mutes (category + optional subject) into a color plus a list of issues.
- `db::server_status` feeds it.

**Task targets.** A task runs on all servers, on groups and/or on servers, minus excluded servers (`TaskRow::applies_to` / `runs_on`). Capabilities filter further (`supported_by`).

**Auth** (migration `0010_users.sql`):
- `auth.rs` holds roles viewer < operator < admin, argon2id passwords, the initial `admin` (random password printed on every start until changed), the login backoff, and `access(method, path)`: the single permission table.
- `api/auth.rs` holds the middleware: session cookie `symoi_session`, CSRF (a JSON body or the `X-Symoi` header is required for writes), the forced password change, and the user / audit endpoints.
- A unit test parses `api/mod.rs` and fails if a route has no deliberate access level. Add new routes to both places.
- CLI for accounts: `scripts/user.sh list|add|reset-password|set|delete` (wraps `symoi user …`). Playwright creates `symoi-e2e-*` accounts with it in `e2e/global-setup.ts`.

**Other backend modules:**
- `notify.rs`: notifications (channels email / webhook / ntfy / gotify, notifier loop with debounce, per-channel state in `notification_state`); API in `api/notifications.rs` (admin only, secrets never returned)
- `capture.rs`: network analysis (tcpdump / tshark over ssh, streamed via SSE, timestamps anchored to the controller clock)
- `api/config.rs`: config export / import, merge / replace
- `sshkeys.rs`
- `logs.rs`: log line classification

## Project rules

- **"All tasks that we build have to be native Ansible playbooks."** (user rule)
  - The only exception is `log_analysis` (LLM, runs in the backend), by the user's decision.
  - No `script:` module, no helper files copied to servers, no heredoc / inline Python or Perl. The test `collectors_are_native_playbooks` guards this.
  - No new backend-internal kinds.
  - Data from servers that is passed into a playbook (e.g. `backup_coverage.yml` gets stored PVE / PBS results) must be base64 JSON that is decoded inside an expression (`executor::coverage_params`). Ansible re-templates plain extra vars and `set_fact` strings, so a guest name like `{{ lookup('pipe', …) }}` would run on the Symoi host. The regression test is `backup_coverage_does_not_template_server_data`.
- **"Implement unit tests for everything we do."** (user rule) Every feature, fix or behaviour change ships with tests in the same release; a bug fix gets a regression test:
  - Rust unit tests in the module
  - a playbook test (with a stub if the tool isn't available locally)
  - API test changes
  - vitest for frontend logic
  - Playwright for UI flows
- **Release routine** (when the user asks for it): run all suites, then bump the version in 4 files:
  - `backend/Cargo.toml`
  - the `symoi` entry in `backend/Cargo.lock`
  - `frontend/package.json`
  - `frontend/package-lock.json` (2 places)

  Then commit to `main` as `Release 0.0.X: <summary>` with a detailed body, push, and run `systemctl --user restart symoi`. Never commit `.claude/settings.local.json` or `config.yaml`.
- Disk space on this machine is tight. `backend/target` grows large; `make clean` or removing `target/debug/incremental` helps.

**Testing on this machine**: `make test-env` starts an isolated second instance (own database on :55434, backend :8081, Vite :5174, `config.test.yaml`, `scripts/test-env.sh`). Use it for browser tests (`SYMO_CONFIG=config.test.yaml make test-e2e SYMO_E2E_URL=http://127.0.0.1:5174`) and manual API checks. Never run tests against the live instance (systemd service `symoi`): its `admin` account, audit log and task targets belong to the user.
