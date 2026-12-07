# Symoi – System and device monitoring

Monitors and maintains a fleet of systems and network devices over SSH and SNMP using
**Ansible** – Linux servers, FreeBSD-based firewalls (pfSense / OPNsense), Proxmox VE and
Backup Servers, and switches (SNMP and/or the switch CLI over SSH) – and shows the result
in a web UI with a green / yellow / red status per device. The plan is general system and
device monitoring; the network topology (LLDP graph, discovery) is being built on top of
the switch support (see `SPECIFICATION.md` § 12.4).

![Status page: every server with its color and open issues](docs/screenshots/01-status.png)

<details>
<summary>More screenshots</summary>

| | |
|---|---|
| ![Server page with issues, mute and console buttons](docs/screenshots/02-server-overview.png) | ![Vulnerabilities (CVEs) with severity filter](docs/screenshots/03-vulnerabilities.png) |
| Server page: issues, mute, console, run tasks | Vulnerabilities (CVEs) with a saved severity filter |
| ![Failed systemd units](docs/screenshots/04-services.png) | ![Tasks with targets, schedule and last run](docs/screenshots/05-tasks.png) |
| Systemd services | Tasks: targets, schedule, last run |
| ![Notification channels and delivery log](docs/screenshots/06-settings-notifications.png) | ![ssh console in the browser](docs/screenshots/07-console.png) |
| Notifications and delivery log | Console (ssh / mosh in the browser) |

Host names and addresses in the screenshots are replaced by examples.
</details>

| Area   | Collected data | Playbook |
|--------|----------------|----------|
| Health | CPU load (load avg / CPU count) | `cpu.yml` |
| Health | RAM + swap usage | `memory.yml` |
| Health | IO pressure (PSI `/proc/pressure/io`; fallback: iowait `/proc/stat`, disk utilization `/proc/diskstats`) | `io_pressure.yml` |
| Health | Disk usage per filesystem | `disk.yml` |
| Health | Disk IO load per physical disk: throughput, IOPS, latency, utilization (busy time) | `disk_io.yml` |
| Health | Network connectivity to a target host (ping, optional TCP port) | `network.yml` |
| Health | Network interface load: rx/tx throughput, packets, errors, drops, link utilization | `net_io.yml` |
| Status | OS vendor, version, kernel (patch level), uptime, **capabilities** (see below) | `os_info.yml` |
| Status | Installed packages | `packages.yml` |
| Status | Upgradable + auto-removable packages (apt, dnf/dnf5/yum, zypper) | `updates.yml` |
| Status | Docker/Podman containers: state, health check, exit code, CPU, memory | `containers.yml` |
| Status | libvirt virtual machines (state, vCPUs, memory, autostart), storage pools, networks | `libvirt.yml` |
| Status | LXC system containers (classic LXC, LXD, Incus): state, autostart, IPv4, memory, CPU time | `lxc.yml` |
| Status | Systemd: failed units (services, timers, mounts, …) and required services that must be running | `services.yml` |
| Status | Vulnerabilities (CVEs) of the installed packages: OSV.dev (Debian/Ubuntu/Proxmox, opt-in), dnf security advisories (Fedora/RHEL), pkg audit (FreeBSD/pfSense/OPNsense) | `vulnerabilities.yml` |
| Status | Disk health: SMART / NVMe (smartctl), Linux software RAID (`/proc/mdstat`), ZFS pools | `disk_health.yml` |
| Status | **SNMP** (switches, servers with an SNMP agent): system information, vendor / model, all interfaces with state, speed, MAC, traffic and errors | `snmp.yml` (net-snmp on the Symoi host) |
| Status | **MAC address table**: learned MAC → port / VLAN and the ARP table, over SNMP (Q-BRIDGE-MIB, else BRIDGE-MIB) or the switch CLI via SSH; kept as MAC history for the MAC trace | `mac_table.yml` (net-snmp on the Symoi host / `show mac address-table`) |
| Status | **Switch hardware** (SSH CLI, Lenovo CNOS: NE0152T, NE2572, …): model, firmware, uptime, power supplies, fans, temperatures, port states – read-only `show` commands | `net_info.yml` (raw, no Python on the switch) |
| Status | **LLDP neighbors** (SSH CLI, Lenovo CNOS): neighbor device, local and neighbor port, capabilities – the links of the network topology | `net_topology.yml` (raw, no Python on the switch) |
| Status | LVM: volume groups, physical volumes (missing), logical volumes (state, health), thin pool / snapshot usage | `lvm.yml` |
| Status | Proxmox VE: quorum, nodes, VMs/containers, storages, last backup jobs (`pvesh`) | `proxmox.yml` |
| Status | Proxmox Backup Server: datastores (usage, estimated full date), garbage collection, verify/sync/prune jobs, backup groups (age, verification), failed backup tasks | `pbs.yml` |
| Status | **Backup coverage**: every guest of a Proxmox VE cluster in a backup job has a recent backup on the (monitored) PBS; guests in no job | `backup_coverage.yml` (stored data only, no connection) |
| Status | pfSense: version, pf state/state table, rules, CARP, gateways, services | `pfsense.yml` |
| Status | OPNsense: version, pf state/state table, rules, CARP, gateways | `opnsense.yml` |
| Status | Apache / nginx: version, running/enabled, config test, ports, vhosts, TLS certificate expiry, access/error logs, usage statistics | `webserver.yml` |
| Status | Log files + systemd journal, transferred, stored and analyzed for errors/warnings | `logs.yml` |
| Maintenance | **Update server**: install all outstanding updates, optionally autoremove and reboot if required | `upgrade.yml` |
| Maintenance | **Remove unneeded packages**: apt/dnf autoremove, zypper unneeded packages (optionally purge configs on apt) | `autoremove.yml` |
| Maintenance | **Clear cache and temp files**: package manager cache, systemd journal older than N days, old files in /tmp and /var/tmp (dry run possible) | `cleanup.yml` |
| Maintenance | **Reboot server**: reboot (optionally only if required) and wait until it is back | `reboot.yml` |
| Maintenance | **Upgrade to next release**: Fedora N → N+1, Debian bookworm → trixie, Ubuntu (`do-release-upgrade`); checks first (repositories, space, held packages), upgrades only on request | `release_upgrade.yml` |
| Analyze | **Log analysis (LLM)**: let a configurable LLM analyze the logs collected in a period | – (runs in the backend) |

Every task kind is exactly one playbook in `ansible/playbooks/` that does that one job and
writes its result as JSON on the controller. The playbooks are plain Ansible – modules and
standard commands, parsed with Jinja in the playbook; no helper scripts are copied to the
servers. `group_vars/all.yml` holds what all of them share (search path for commands in
`sbin`/`snap` directories). `ping.yml` is used by "Test connection".

**Network Analysis** (sidebar → Network) is not a periodic task: it runs tshark (Wireshark)
or tcpdump on one or more of the defined servers on demand and streams the output live into
the browser – per server or merged and sorted by time, with per-server capture filters,
selectable interfaces (shown with their configured subnets) and colored output. Interfaces
are detected with `ip -o addr show` (Linux) or `ifconfig -a` (BSD: pfSense, OPNsense, …).
Changing the filter, interface or tool of a running capture restarts it automatically.

**Console** (button on a server's page, operators and admins) opens an interactive shell on
the server in a new browser tab: xterm.js talks over a WebSocket to an `ssh` (or `mosh`)
process the backend starts in a pseudo terminal. It uses the server's stored credentials –
the SSH key in a private temporary file, or the password through `sshpass -e` (environment,
never the command line) – and the configured host key checking. *Root shell* runs `sudo -i`
after the login. mosh can be chosen when it is installed on the Symoi host and the package
inventory of the server does not lack it (it needs UDP 60000–61000). Every session is
written to the audit log (opened / closed, with the reason and duration); sessions close
after 30 minutes without input, and at most 32 run at the same time.

### Network Analysis – time synchronization

Every output line carries exactly **one absolute timestamp**: the packet's capture time on
the Symoi controller's clock, displayed as `HH:MM:SS.mmm`. The timestamps printed by
tcpdump/tshark on the servers are never shown, because server clocks can run fast or slow
and live in different time zones. Instead the backend *anchors* each capture:

1. tcpdump/tshark print their own wall-clock timestamp on every packet line
   (`tcpdump -tt`, `tshark -t ad`). The backend parses and strips it.
2. The **first timestamped packet line** of a capture establishes a constant offset
   between the server's printed timestamps and the controller clock:
   `offset = receive_time(first line) − remote_timestamp(first line)`. Clock skew and
   time zone difference are absorbed by this one number.
3. Every following timestamp is mapped as `remote_timestamp + offset`, which keeps the
   capture tool's sub-second precision and removes per-line network transit jitter.
   The residual error is the change of the SSH transit time since the anchor line –
   milliseconds on a stable connection.

Timestamps are rendered in the time zone of the viewing browser by default; the general
settings offer a fixed time zone (UTC or any IANA zone) instead.

## Users, login and roles

Symoi needs a login. On the **first start** it creates the user `admin` with a random
password and prints it in the log on every start until it is changed:

```
==================================================
  Symoi initial login:  admin / Xk3v-9fQp-7RtM-2bWz
==================================================
```

(`journalctl --user -u symoi`, `scripts/run.sh logs`, or the terminal of `make run`). The first
login asks for a new password (at least 12 characters).

| Role | May |
|---|---|
| Viewer | see status, servers, results, packages, logs, runs and tasks |
| Operator | also run tasks (including maintenance: updates, reboot, release upgrade), mute alarms, network analysis, console |
| Admin | also change servers, groups, tasks and playbooks, SSH keys, settings, the LLM, configuration export/import, users and the audit log |

*Settings → Users* (admins) creates users with a one-time password, changes roles, resets
passwords, disables and deletes users; *Settings → Audit log* lists logins, failed logins and
user changes. Every run records who started it ("By" in the run lists). Sessions are cookies
(HttpOnly, SameSite=Strict) that end after 12 hours without activity or after 7 days; a role
change, disabling or a password reset logs the user out. After 5 failed logins for a user name
or address, further attempts wait 15 s, doubling up to 5 minutes.

Command line (e.g. when every admin is locked out) – `scripts/user.sh`, in container mode
`podman exec -it <project>_backend_1 symoi user …`:

```bash
scripts/user.sh list
scripts/user.sh add alice operator          # prints a one-time password
scripts/user.sh reset-password admin        # new one-time password, re-enables the account
scripts/user.sh set ci-bot viewer < pwfile  # password from stdin, no forced change (automation)
scripts/user.sh delete alice
```

Served over HTTPS behind a reverse proxy, the cookie is marked `Secure` automatically when the
proxy sends `X-Forwarded-Proto: https`; otherwise set `backend.cookie_secure: true`.

## Architecture

```
 React/TS/Tailwind (Vite)  ──/api──▶  Rust (Axum + Tokio)  ──▶  PostgreSQL
                                        │  scheduler (15 s tick) + executor (bounded concurrency)
                                        ▼
                                 ansible-playbook  ──ssh──▶  servers and devices
```

* `backend/` – Rust. `ansible.rs` builds a private temp dir per run (0600 inventory with
  password or key file, `vars.json` with task parameters) and runs `ansible-playbook`;
  `executor.rs` stores results / log files; `scheduler.rs` runs due periodic tasks and
  retention cleanup; `status.rs` turns the latest data into a color + issues;
  `logs.rs` classifies log lines. REST contract: [`docs/API.md`](docs/API.md).
* `frontend/` – React + TypeScript + Tailwind + Vite. Screens: Status dashboard, server
  drill-down (history charts per datapoint, packages, updates, logs, runs), Servers,
  Tasks, Settings (SSH keys, default run rate, thresholds).
* `ansible/` – the playbooks.

### Status colors

* **green** – contacted successfully recently, no issues.
* **yellow** – needs attention: warn thresholds exceeded, packet loss, upgradable or
  removable packages, error lines in logs, a task's last run failed.
* **red** – severe: server unreachable or no successful contact for `stale_after_seconds`,
  CPU / RAM / disk / IO pressure / disk busy time / link utilization above critical threshold,
  network target unreachable or port closed.
* **grey (unknown)** – never contacted or disabled.

Issues can be **muted** per entry (e.g. one full filesystem – the others stay active), per
category, or for the whole server. The version shown in the UI includes the git commit of
the build.

Thresholds and the default job run rate (600 s) are editable in *Settings*. On first start one
task per kind is created (all servers, periodic; packages / updates / OS info / logs every
3600 s, the rest use the default rate).

## Requirements

* Rust ≥ 1.80, Node ≥ 20, PostgreSQL ≥ 13
* `ansible-core` (`ansible-playbook` in `PATH`), `ssh`, `ssh-keygen`, and `sshpass` for
  password authentication; optional `mosh` for the console; the net-snmp tools
  (`net-snmp-utils` / `snmp`) for switches
* Monitored servers: SSH + Python 3 (standard for Ansible). Switches need only SSH (the CLI
  tasks use `raw`, no Python on the device) and/or SNMP. Optional `sudo` (enable
  "use sudo" on the server to read root-only logs such as `/var/log/messages`).

Install everything with:

```bash
make install-deps                                  # = scripts/install-deps.sh
scripts/install-deps.sh --dry-run                  # show what would be done;  --yes: no prompts
scripts/install-deps.sh --no-os                    # only the Python part;     --no-python: only OS packages
scripts/install-deps.sh --with-postgres            # also the PostgreSQL server (for --mode host)
```

The script first checks which packages the configured repositories provide and only
installs those (a single unknown package would make the whole install fail). Fallbacks:
`python3-venv` → `python3.X-venv` → `python3-virtualenv`; no packaged `podman-compose` →
installed with pip into `./.venv`; no `podman` → Docker (`docker.io` + compose); no
`sshpass` → warning, only SSH key authentication works. It ends with a version check.
Debian 12 / Ubuntu 24.04 ship Rust and Node.js versions that are too old – install Rust
with [rustup](https://rustup.rs) and Node.js ≥ 20 from NodeSource there. All dependencies
with versions are listed in `requirements.txt`; the scripts use `./.venv` automatically.

All scripts live in `scripts/` and are wired into the `Makefile` – `make` lists the targets,
extra options go into `ARGS`, e.g. `make run ARGS="--mode host -d"`.

## Running

```bash
make run / run-host / run-containers / stop / status / logs   # = the commands below
scripts/run.sh                         # = start --mode dev
scripts/run.sh start --mode dev        # DB container + backend + Vite dev server on the system -> http://127.0.0.1:5173
scripts/run.sh start --mode host       # everything on the system, no containers               -> http://127.0.0.1:5173
scripts/run.sh start --mode containers # db, backend, frontend in three containers              -> http://127.0.0.1:8080
scripts/run.sh stop                    # stop everything (any mode); data is kept
scripts/run.sh status                  # what is running
scripts/run.sh logs                    # follow logs (containers / background processes)
```

Options: `-d` / `--detach` runs in the background (stop with `scripts/run.sh stop`),
`--release` (dev/host) runs the release backend serving the built UI on :8080 instead of
the Vite dev server, `--db-only` starts only the database. Without `--detach`, Ctrl-C
stops backend and frontend; the database keeps running.

| Mode | Database | Backend / frontend | Needs |
|---|---|---|---|
| `dev` (default) | container (`docker-compose.yml`, port 55433) | on the system, Vite hot reload | compose tool, Rust, Node |
| `host` | private PostgreSQL cluster in `.run/postgres` (port 55433), or an existing server via `DATABASE_URL` | on the system | PostgreSQL server binaries (`scripts/install-deps.sh --with-postgres`), Rust, Node |
| `containers` | container | `backend/Containerfile` (Rust build + ansible-core), `frontend/Containerfile` (nginx, proxies `/api`) via `docker-compose.app.yml`; images are rebuilt as needed | compose tool only |

### Start at boot (systemd)

```bash
make service-install                 # = scripts/install-systemd.sh install
make service-install ARGS=--release  # run.sh options, e.g. the release backend serving the built UI
systemctl --user status|restart|stop symoi
journalctl --user -u symoi -f        # logs
make service-uninstall
```

Installs `~/.config/systemd/user/symoi.service` (from `scripts/systemd/symoi.service.in`),
a **user** service running `scripts/run.sh start` in the foreground with your podman, ansible
and repository, enables and starts it, and enables lingering (`loginctl enable-linger`) so
it starts at boot without a login. It restarts after a crash; stopping it stops backend and
frontend, the database container keeps running. Stop a `run.sh` started by hand first.

In container mode `localhost` inside the backend container is the container itself –
monitor the container host via its IP address or `host.containers.internal`. Rootless
containers cannot `ping`, so the network task needs `check_port` there.

## Configuration (`config.yaml`)

All settings – ports, database name/user/password or an external database URL, backend
options, compose project name, run directory and test settings – live in **`config.yaml`**.
It is created from the documented template [`config.example.yaml`](config.example.yaml)
on first use and is **not tracked by git** (it contains passwords; it is also excluded from
container build contexts).

Every step reads it: `scripts/run.sh` (database, backend, Vite, compose files),
`scripts/build.sh`, `scripts/test.sh`, `scripts/cleanup.sh` and the `Makefile`. The
backend gets its settings from `run.sh` as environment variables (table below).

```bash
make config                                   # create/validate config.yaml, show effective settings (passwords masked)
SYMO_CONFIG=/path/other.yaml scripts/run.sh   # use another file, e.g. for a second, independent instance
SYMO_BACKEND_PORT=9090 make run               # one-off override via environment variable
```

Environment variables override the file: `SYMO_DB_HOST/PORT/NAME/USER/PASSWORD`,
`DATABASE_URL` (= external server), `SYMO_BACKEND_HOST/PORT`, `SYMO_FRONTEND_HOST/PORT`,
`SYMO_FRONTEND_ALLOWED_HOSTS`, `SYMO_PROJECT`, `SYMO_CONTAINERS_HOST`, `SYMO_UI_PORT`,
`SYMO_API_PORT`, `SYMO_RUN_DIR`, `MAX_CONCURRENT_RUNS`,
`RUN_TIMEOUT_SECS`, `SYMO_HOST_KEY_CHECKING`, `RUST_LOG`, `TEST_DATABASE_URL`,
`SYMO_TARGET_PORT`. The loader (`scripts/lib/config.py`) uses PyYAML if available and
otherwise a built-in parser, so it works before `install-deps.sh` has run (it needs `python3`).

All services bind to `127.0.0.1` by default (`database.host`, `backend.bind_address`,
`frontend.bind_address`, `containers.bind_address`). Set `0.0.0.0` to make them reachable
from the network – then serve the UI over HTTPS (reverse proxy), the login cookie and
passwords travel in plain text otherwise. When the Vite dev server is opened via a DNS name, list it in
`frontend.allowed_hosts`.

Database credentials are applied when the database is **created** (container volume or
`.run/postgres`). To change them later, either change them in PostgreSQL as well
(`ALTER USER … PASSWORD …`) or start with a new database (`make stop`, then remove the
volume `<project>_symoi-pg` or `.run/postgres` – this deletes the collected data).

Building and cleaning up separately:

```bash
make build                    # = scripts/build.sh: frontend/dist + backend/target/release/symoi
make build-test               # build and run all tests;  make build-debug: debug build
make db                       # only PostgreSQL on 127.0.0.1:55433
make clean                    # = scripts/cleanup.sh: remove target/, dist/, node_modules/, caches, logs
make distclean                # also the container images and ./.venv (scripts/cleanup.sh --all)
```

`scripts/cleanup.sh --dry-run` shows what would be removed (with sizes); it asks before
deleting (`--yes` skips that) and refuses while Symoi is running. Data – the database
volume and `.run/postgres` – is never removed.

Backend environment variables (set by `scripts/run.sh` from `config.yaml`; only needed
when starting the binary by hand):

| Variable | Default | |
|---|---|---|
| `DATABASE_URL` | – (required) | `postgres://user:pass@host:port/db` |
| `BIND_ADDR` | `0.0.0.0:8080` | |
| `PLAYBOOK_DIR` | `../ansible/playbooks` | |
| `STATIC_DIR` | `../frontend/dist` | built UI, served with SPA fallback |
| `MAX_CONCURRENT_RUNS` | `8` | parallel ansible-playbook processes |
| `RUN_TIMEOUT_SECS` | `300` | per playbook run |
| `SYMO_HOST_KEY_CHECKING` | `false` | `true` = require known host keys in `~/.ssh/known_hosts` |
| `ANSIBLE_PLAYBOOK` | `ansible-playbook` | binary path |
| `SYMO_COOKIE_SECURE` | `false` | `true` = login cookie only over HTTPS |
| `RUST_LOG` | `info` | |

Migrations run automatically on start.

## Tests

```bash
make test
```

* **Playbook tests** (`backend/tests/playbooks.rs`) – one or more test per task: runs every real
  playbook through the backend runner against localhost (`ansible_connection=local`),
  validates the output with the same typed structs the backend stores, and checks
  plausibility (e.g. `/` is in disk usage, kernel matches `uname -r`, ping to 127.0.0.1
  succeeds and to TEST-NET fails, logs are truncated to `max_bytes`, missing files are reported,
  the dpkg/rpm package fallback matches `package_facts`, unreachable SSH is detected).
* **Unit tests** – status rules per kind/threshold, log classifier, parameter validation
  (incl. rejection of injected `ansible_*` variables), inventory generation, error extraction,
  SSH key import/generation, scheduler due-logic.
* **API tests** (`backend/tests/api.rs`, `backend/tests/auth.rs`) – full CRUD / validation /
  status flow and login / roles / sessions / user management against a real database. Needs `TEST_DATABASE_URL` pointing to a **throw-away** database (schema is wiped);
  skipped otherwise.
* **Frontend** – vitest unit tests for formatters, status mapping, params, time ranges, logs.
* **Browser smoke tests** (`make test-e2e`, `frontend/e2e/`) – Playwright with headless Chromium
  against the **running** app (`SYMO_E2E_URL`, default the Vite dev server on :5173): status
  page, every server page with the tabs its capabilities allow, the Backup Server tab and the
  backup coverage, login, forced password change, viewer restrictions and user management. No task
  is started; servers are discovered through the API, parts without a matching server are skipped.
  The tests create the accounts `symoi-e2e-*` with `scripts/user.sh` and delete them afterwards. Screenshots land in `frontend/test-results/`.
  One-time setup: `cd frontend && npx playwright install chromium` (needs a few system
  libraries – `npx playwright install-deps` lists / installs them).

* **Isolated test instance** (`make test-env`) – a second, completely separate Symoi for
  testing (`config.test.yaml`): its own database container (port 55434), backend on :8081 and
  Vite dev server on :5174, next to the real installation. Browser tests and manual API checks
  against it never touch the real data – no live servers, no admin account, no audit log:

  ```bash
  make test-env                                   # start (scripts/test-env.sh start)
  SYMO_CONFIG=config.test.yaml make test-e2e SYMO_E2E_URL=http://127.0.0.1:5174
  make test-env-stop                              # stop (database volume is kept)
  make test-env-reset                             # stop and wipe the test database
  ```

  On the empty test database the server-specific specs skip themselves (as without a matching
  server); add a device in its UI (e.g. the `make target` container) to exercise them. The API
  integration tests can use its database as `TEST_DATABASE_URL`
  (`postgres://symo:symo-test@127.0.0.1:55434/symoi`). The initial `admin` password of the test
  instance is printed in its log (`scripts/test-env.sh logs`) on every start until changed.

### Capabilities: which tasks run where

The *OS information* task detects what a server offers:
`linux` or `freebsd`/`openbsd`/`netbsd` + `bsd`, `proxmox`, `pbs` (Proxmox Backup Server), `pfsense`, `opnsense`, `apache`,
`nginx`, `docker`, `podman`, `libvirt`, `lvm` (an active logical volume exists), `lxc` (LXC, LXD or
Incus installed). Every task kind declares what it needs
(`requires` in `/api/task-kinds`):

* any server – CPU, memory, disk, network, OS information, packages, logs, reboot
  (CPU, memory and disk have BSD branches: `sysctl`, `swapinfo`, `df`/`mount -p`);
* `linux` – IO pressure, disk IO, network IO, updates, update server, remove unneeded
  packages, clear cache and temp files, upgrade to next release (also run before the first detection);
* a specific capability – containers (docker/podman), VMs (libvirt), LXC (lxc), LVM (lvm), Proxmox VE and backup coverage (proxmox), Proxmox Backup Server (pbs), pfSense,
  OPNsense, web server (apache/nginx). They wait until *OS information* has detected the server.

When **adding or editing a server**, the capabilities can be selected by hand or detected with
**Probe capabilities** (connects with the values entered in the dialog – nothing is saved –
and runs the OS information playbook once; a fresh SSH login, so wrong credentials are not
hidden by a cached connection). From the capabilities and the tasks' targets the dialog
suggests which tasks run on the server; every task can be checked or unchecked. Saving assigns
exactly these tasks (as in the server's *Tasks* tab) and, for a new server, optionally starts
the selected monitoring tasks right away. Every OS information run replaces the stored
capabilities with the detected ones.

Tasks a server does not support are skipped by the scheduler and "Run tasks" (an explicit run
returns a clear error), are not offered in the server's "Run tasks" menu, and their tabs are
hidden. Run *OS information* again after installing new software to detect it right away (it
runs hourly by default).

### Proxmox VE, pfSense / OPNsense, web servers

All three need "use sudo" (or root): `pvesh` and `pfctl` require root, the web server config
test, certificates and logs are usually root only. *Proxmox VE* reports the cluster quorum, all nodes, VMs and containers (CPU, memory,
uptime), storages and the last vzdump jobs of the node. *pfSense / OPNsense* report the packet
filter state, state table usage, rule count, CARP VIPs, gateway status (pfSense:
`pfSsh.php playback gatewaystatus`, OPNsense: `pluginctl -r return_gateways_status`) and on
pfSense the service status. *Web server* checks Apache (`apachectl -t/-S/-D DUMP_INCLUDES`) and
nginx (`nginx -t/-T`): running and enabled at boot, configuration test, `Listen`/`listen`
ports, virtual hosts and the expiry of the configured TLS certificates (`openssl x509`).

The web server task also handles the **log files**: the access and error logs named in the
configuration (`CustomLog`/`ErrorLog`, `access_log`/`error_log`; the distribution's default
locations if none are configured) are transferred – the last `log_max_bytes` of each, as with
the *Log files* task – stored, analyzed for errors and warnings, shown in the *Logs* tab (linked
from the *Web server* tab) and included in the LLM log analysis (`collect_logs` = off skips
this). **Usage statistics** come from the newest `stats_lines` lines (default 10 000) of each
access log (combined, common and vhost_combined format), computed on the server with
`awk`/`sort`: requests, request rate, traffic, distinct clients, status codes, top 10 paths
(without query string) and top 10 clients. Alarm: 5xx responses ≥ 5 % (warning) or ≥ 25 %
(critical) of at least 50 requests.

### Proxmox Backup Server and backup coverage

*Proxmox Backup Server* (`pbs`, needs root or sudo) reads the local API with
`proxmox-backup-debug api get` – read-only, no API token needed. It reports per datastore the
usage, PBS's own **estimated full date** (warning when within `full_warn_days`, also when it is
already in the past), maintenance mode, the last **garbage collection** (failed or older than
`gc_max_age_days`) and whether snapshots are verified (warning for a datastore with snapshots but
neither a verify job nor `verify-new`, `check_verify`); the verify / sync / prune jobs (a failed
verify job is critical); every **backup group** with its newest snapshot (older than
`stale_backup_hours`, default 36 → warning; `ignore_groups` for retired guests) and the
verification of the newest snapshot (failed → critical); and the failed backup related tasks of
the last 24 hours (backup, verify, sync, prune, GC – not `aptupdate`). Every issue is its own
entry and can be muted on its own. Tab: *Backup Server*.

*Backup coverage* (`backup_coverage`, on Proxmox VE servers) needs no connection: it compares the
latest *Proxmox VE* data – which now also contains the storages of type `pbs`, the backup jobs
with the guests PVE resolves for them (`/cluster/backup/<id>/included_volumes`: VMID lists, *all*,
pools, excludes) and the guests in no job – with the latest data of all monitored Backup Servers:

1. the PVE storage is matched to a monitored PBS by its **certificate fingerprint**, then by
   address or host name; then datastore and namespace;
2. per guest in an enabled backup job: no group `vm/<vmid>` / `ct/<vmid>` there → **critical**;
   newest snapshot older than `max_age_hours` (36) → warning; snapshot comment ≠ guest name
   (with the default notes template `{{guestname}}`) → warning, the VMID may have been reused;
3. guests (not templates) in no backup job → warning (`report_not_in_job`, `ignore_vmids`);
4. backup groups on the matched datastores without a guest in the cluster are listed (with
   their size) – candidates for removal.

Issues are raised on the node a guest runs on, so a cluster wide job is not reported on every
node. A backup target that is not a monitored PBS is shown, but not reported. Shown in the
*Proxmox VE* tab.

### Clear cache and temp files

Maintenance task (manual, confirmation in the UI, needs sudo/root): runs `apt-get clean` /
`dnf clean all` / `yum clean all` / `zypper clean --all`, `journalctl --vacuum-time=<N>d`
(default 30 days, 0 = keep) and deletes files and symlinks in `/tmp` and `/var/tmp` whose
modification **and** access time are older than N days (default 10, 0 = keep), then empty
directories. It stays on the filesystem of the temp directory and skips sockets of running
services (`.X11-unix`, `systemd-private-*`, …). *Dry run* only reports what would be freed.
The result (freed bytes per step) is shown in the *Updates* tab.

### Upgrade to the next release

Maintenance task (manual, needs sudo/root) for **Fedora**, **Debian** and **Ubuntu**. It runs
in two phases and **checks only by default** – the *Run tasks* dialog has a *Check only*
switch (on each time the dialog opens) to run the real upgrade:

1. **Checks** – change nothing: privileges, supported distribution (Proxmox VE and Proxmox
   Backup Server are refused, they have their own procedure; Fedora in a container too), the
   target release (Fedora: N+1, must be released unless `allow_unreleased`; Debian: the next
   codename, must be the current stable; Ubuntu: the next supported release from the
   meta-release list, following the `Prompt` setting), free space on `/`, `/var` (`min_free_gb`,
   default 5) and `/boot`, held packages and broken dpkg state, and **every repository that
   depends on the release**: apt sources whose suite contains the codename (`bookworm`,
   `bookworm-security`, `bookworm-pgdg`, …) are probed for the target suite through apt's own
   transport (proxies and `auth.conf` apply); third-party dnf repositories are loaded for
   `--releasever=N+1` into a throw-away cache. **A repository missing for the target release
   is an error: the upgrade is not started and nothing is changed** – the run fails with the
   list of missing repositories.
2. **Upgrade** – only with *Check only* off and no error: install the current release's
   updates, switch to the target (Debian: back up `/etc/apt/sources*` to
   `/root/symoi-apt-sources-<time>`, replace the codename, restore on a failed `apt-get update`;
   Ubuntu: `do-release-upgrade`, then re-enable the checked third-party sources; Fedora:
   `dnf system-upgrade` / `dnf5 offline`), reboot (not in containers) and verify the new release.
   The long steps run as async jobs on the server, so they survive a dropped SSH connection
   or a backend restart.

The report (checks, repositories, phase reached, error) is shown in the server's *OS* tab,
also for blocked or failed runs; a check-only run with errors raises a warning. After a
successful upgrade OS information, updates and packages are refreshed. Make a backup or
snapshot first.

### Tables

All tables of the server view (filesystems, disk IO, interfaces, containers, VMs, pools,
packages, Proxmox, gateways, certificates, …) can be sorted by clicking a column header.

### Systemd services and disk health

*Systemd services* reads `systemctl list-units --failed` and `systemctl show` (no sudo needed).
Every failed unit is a warning unless it matches a pattern in "Ignore failed units"
(e.g. `dnf-makecache.*`). Units listed under "Required services" (`.service` may be omitted) are
critical when they are not installed, masked or not active.

*Disk health* (hourly) reads `smartctl -a -j` for every disk `smartctl --scan-open` finds
(smartmontools 7 or newer, needs sudo/become), `/proc/mdstat` and `zpool list`. Critical:
SMART failed, NVMe critical warning, pending / uncorrectable sectors, spare at or below the
threshold, endurance used up, temperature above the critical threshold (default 65 °C),
degraded md array, ZFS pool not ONLINE or above the disk critical threshold. Warning:
reallocated sectors, media errors, grown defects, CRC errors (often the cable), ≥ 90 %
endurance used, temperature above the warning threshold (default 55 °C), a running RAID
resync / recovery, pool capacity above the disk warning threshold. Virtual disks without SMART
are listed with the reason and are not an issue.

### Devices: switches and SNMP

The *Devices* page lists servers and **switches** (type column and filter). A switch is
reached over **SSH, SNMP or both**: in the device dialog choose *Switch (SSH / SNMP)*, the
platform (FS FSOS for the S3900 / S5850, Lenovo CNOS / ENOS, other) and switch on
*Log in over SSH* (port, user, SSH key or password – for the console and the planned
CLI-based features) and / or *Poll over SNMP*. Symoi polls over **SNMP** from the Symoi host
with the net-snmp tools (`net-snmp-utils` / `snmp`). The SNMP access:

* **v1 / v2c** with the device's own read-only community, or the **global default community**
  (Settings → SNMP, admins) for all devices without their own;
* **v3** with user, security level, authentication (MD5, SHA, SHA-224 … SHA-512) and privacy
  (DES, AES, AES-192, AES-256) passphrases.

Communities and passphrases are never shown again (leave the field empty to keep them) and
never appear on a command line: the backend writes them into a private `snmp.conf` for each
run. Servers can be polled over SNMP in addition to SSH ("Also poll over SNMP").

The *SNMP* task (every 5 minutes, only on devices with SNMP) reads the system group
(description, uptime, contact, location; vendor, model and OS version where recognized) and
every interface (name, alias, admin / operational state, speed, MTU, MAC, traffic and error
counters, 64-bit where available). Switches only run device tasks; their page shows the tabs
*Hardware*, *SNMP*, *MAC table*, *Topology* (each as far as the device's access allows), plus
*Tasks* and *Task runs*. No SNMP response makes a switch red; ports listed in the
task's *Ports that must be up* (`watch_ports`, e.g. uplinks) raise a warning when they are
down. *Test connection* of a switch checks every configured access: an SSH login (a raw
`show version`, no Python needed; the exit code is ignored) and one SNMP query. Switches
with SSH get a plain ssh *Console* (no mosh, no root shell).

### Switch CLI over SSH (Lenovo CNOS)

Switches with *Log in over SSH* get the *Switch hardware and firmware (SSH)* task. It sends only
read-only `show` commands (`show version`, `show inventory`, `show env fan detail`, `show env
power`, `show env temperature`, `show interface status`) with Ansible's `raw` module, so the
switch needs no Python. The *Hardware* tab shows model, firmware, uptime, power supplies, fans,
temperatures and all ports. A failed power supply makes the switch red, a stopped fan or a
temperature warning yellow. Supported so far: Lenovo CNOS (recorded on an NE0152T with CNOS
10.10.8.0; NE2572 and NE1032 run the same CNOS); other platforms report "not supported".

The same switches also get the **LLDP neighbors** task (`net_topology.yml`, every 15 minutes,
read-only `show lldp neighbors` and `show lldp neighbors detail`): per port the neighbor device,
its port and its capabilities, chassis id, management addresses and system description –
together the links of the network. The device's *Topology* tab lists them; LLDP switched off on
the switch is reported as a warning (enabling it will stay an explicit step).

**Network → Topology** shows these links as a graph (green circles = devices colored by status,
click to open the device; outlined squares = unmanaged LLDP neighbors; dashed = seen from one
side only). **Network → Discover** (operators) crawls the network from seed switches: every hop
logs in to the LLDP neighbors with the credentials of the device they were found on – read-only
`show` commands, only addresses inside the allowed networks (default: the /24 of every seed), up
to a hop limit. The report lists found devices (with their platform), unmanaged hosts and the
links seen; **nothing is added automatically** – every discovered device has an *Add as device*
button that prefills address and platform, you choose the credentials. The crawl never changes a
switch configuration; enabling LLDP stays an explicit step (planned).

### MAC history and MAC trace

The *MAC address table* task (every 15 minutes) reads which MAC address a switch has learned on
which port and VLAN, plus its ARP table (IP ↔ MAC) – over SNMP when it is configured and answers,
else over the switch CLI via SSH (`show mac address-table`, `show ip arp vrf all`; task option
*Source*: auto / snmp / cli). Symoi keeps
every sighting with first and last seen (*MAC history retention* in the settings, default 90
days). The switch page gets a *MAC table* tab (current entries, optionally the ones no longer
seen, MACs per port, the ARP table).

**Network → MAC trace** (also for viewers) answers "where is this device plugged in?": enter a
MAC address in any notation (`aa:bb:cc:dd:ee:ff`, `aa-bb-…`, `aabb.ccdd.eeff`), at least 4 hex
digits of one, or an IPv4 address (looked up in the ARP tables). The result shows where the MAC
is now – the **access port** is the current port with the fewest MAC addresses, since uplinks
carry many – where it was before, its IP addresses and, if it belongs to a Symoi device, which
interface.

### Vulnerabilities (CVEs)

The *Vulnerabilities* task (daily) lists known vulnerabilities of the installed packages with
severity, installed and fixed version and a link to the advisory:

* **Fedora / RHEL / Alma / Rocky:** the security advisories of `dnf` / `dnf5` for available
  updates (`--updates --security --with-cve`); nothing leaves the server. Advisories an installed
  newer version already fixes (several kernels installed) are dropped.
* **Debian / Ubuntu / Proxmox VE / PBS:** [OSV.dev](https://osv.dev). This is **opt-in**: switch
  on *Query OSV.dev* in the task parameters. The names and versions of the installed source
  packages (no host names) are then sent from the Symoi host to `api.osv.dev`. Proxmox's own
  packages are in no CVE database and are listed as *not covered*.
* **FreeBSD / pfSense / OPNsense:** `pkg audit` (VuXML; refreshes the database with `-F`, falls
  back to the existing one when that fails). VuXML has no severity, so these entries are
  *unknown* – set the filter to *all* to see them as issues.

Severity scale: critical / high / medium / low / unknown. The distribution's own rating (Debian
urgency, Ubuntu priority, Red Hat severity) wins, otherwise the CVSS v3 base score is computed
from the advisory's vector.

The **vulnerability filter** (Settings → General → *Vulnerability filter*, default: high and
above, only with an available fix) decides which entries become issues: one issue per package,
critical when a critical / high vulnerability has a fix, otherwise a warning. A task can
override it (parameters *Minimum severity* / *Only with a fix*). The server's *Vulnerabilities*
tab shows the list with a view filter and search; admins can save the view filter as the global
filter there.

### LVM and LXC

*LVM* reads `vgs`, `pvs` and `lvs` (column output, works with old lvm2 versions too; needs
sudo/become). Critical: partial volume group / missing physical volume, invalid snapshot,
logical volume health partial/failed/needs repair, thin pool data or metadata above the disk
critical threshold. Warning: thin pool or snapshot usage above the disk warning threshold,
other health flags (refresh needed, mismatches), lvm errors. A fully allocated volume group is
not an issue.

*LXC* lists classic LXC containers (`lxc-ls --fancy`, `lxc-info` for memory/CPU of running
ones), LXD (`lxc list --format json`) and Incus (`incus list --format json`, containers and
VMs). Warnings: containers set to autostart that are not running, frozen containers, manager
errors (e.g. missing permissions); critical: containers in an error state.

### Containers and virtual machines

*Containers* lists Docker and Podman containers, *Virtual machines* the libvirt domains,
storage pools and networks (`virsh`, connection URI configurable, default `qemu:///system`).
With "use sudo" root's
containers / the system libvirt instance are visible; without it only what the login user may
see (Docker: `docker` group, Podman: rootless containers, libvirt: `libvirt` group). Warnings:
unhealthy, restarting or dead containers, unreachable engines; crashed (critical) or paused
VMs, autostart VMs that are not running, inactive or full storage pools (disk thresholds),
inactive autostart networks. Exited containers are not an issue (one-off jobs).

### Task groups

Every task kind belongs to one task group:

* **Monitoring** – health and status data (the default: periodic, preselected, and what runs
  when nothing is selected explicitly).
* **Maintenance** – *Update server*, *Remove unneeded packages* and *Reboot server* change the server. The seeded tasks are
  **not periodic**, they only run when selected explicitly and the UI asks for confirmation.
  Both need sudo ("use sudo" on the server) or a root login and stop before changing anything
  otherwise. *Update server*: refresh package cache (default on), remove unneeded packages,
  reboot if required (default off); may take up to an hour, afterwards updates, packages and OS
  info run immediately; a required reboot shows a warning until the server reports a new boot
  id. *Reboot server*: optionally only if a reboot is required; afterwards OS info runs.
* **Analyze** – *Log analysis (LLM)*, see below. Not periodic by default.

**Run tasks ▾** (on a server page and per server group) lists the tasks that apply, grouped by
task group with one-click presets (Monitoring / Maintenance / Analyze / None). The Tasks page
filters by task group; *Run now* on a maintenance task asks for confirmation as well.

### Export / import of the configuration

*Settings → Export / import configuration* saves the whole configuration as one JSON file:
servers, server groups, SSH keys, tasks (including their own playbooks), general and LLM
settings, mutes and network analysis preferences. Collected data (results, runs, logs) and
`config.yaml` are not part of it. Objects reference each other by name, so the file can be
imported into another installation.

* **Include secrets** (default on) puts server passwords, private SSH keys and the LLM API key
  into the file **in plain text** – store it like a password. Without secrets, an import keeps
  the passwords / keys already stored; new SSH keys cannot be created from such a file.
* **Merge** creates and updates objects by name and keeps everything else; **Replace** makes
  the configuration equal to the file – servers not in the file are deleted together with their
  collected data.
* Every import is validated like the dialogs (parameters, playbook syntax, references) and
  applied in one transaction. The UI first runs a dry run and shows what would change.

API: `GET /api/config/export?secrets=true|false`, `POST /api/config/import`
(`{config, mode: "merge" | "replace", dry_run}`).

### Server groups

Servers can be members of any number of **server groups** (Devices page → *Server groups*, or
in the device dialog). A whole group can run a selection of tasks at once, and the status
dashboard filters by group.

### Own playbooks

Every task can run its own playbook, edited in the task dialog (YAML editor with syntax
highlighting, *Check syntax* runs `ansible-playbook --syntax-check`):

* **New tasks** start as kind **Custom playbook** with an empty editor (*Insert example* adds a
  template). A custom playbook writes any JSON object to `{{ output_file }}` on the controller;
  optional keys `status` (`ok` / `warning` / `critical`) and `message` set the server status
  (mute category `custom`), the rest is shown in the server's **Custom** tab – one entry per
  custom task.
* **Choosing a built-in kind** puts a copy of its playbook into the editor. Edits are stored
  with the task (badge *own playbook* in the task list, *Reset to built-in* in the dialog); an
  unchanged copy is stored as "built-in" and keeps following updates of the built-in playbook.
  The result must keep the built-in structure (it is validated the same way); the shared
  variables (`group_vars/`) and includes are available to copies.

The playbook is syntax-checked when the task is saved. See the security note below.

### Task targets

A task runs on **all servers** (also servers added later), on selected **groups** and/or
selected **servers** – minus **excluded** servers. Nothing selected means the task runs nowhere
(deleting the only target server no longer turns a task into an "all servers" task). The
selection can be changed in two places that work the same way:

* the task dialog (Tasks page) – "All servers", groups, and a checkbox per server showing
  whether the task runs there and why (*via all servers*, *via group …*, *excluded*);
* the **Tasks** tab of a server – one checkbox per task for this server.

Unchecking a server that is included via "All servers" or a group excludes it; checking it
again removes the exclusion or adds the server explicitly. Tasks the server does not support
(capabilities) stay assigned but are skipped and marked as such.

### Notifications

Under **Settings → Notifications** (admins) Symoi sends messages by **email** (SMTP),
**ntfy**, **Gotify** or a **webhook** (JSON POST; e.g. for chat bridges):

* a *problem* message when a server gets a new issue (critical first, e.g.
  `CRITICAL web01: Disk / is 95% full (+1 more)`), a *recovery* message when its issues are
  resolved, optionally a *reminder* every N minutes while issues stay open
* per channel: warnings + critical or critical only, quiet hours (time of the Symoi host;
  messages are held back and the changes sent afterwards)
* muted issues are not sent; an issue has to last 60 s before it is sent (no messages for
  short spikes); a failed delivery is retried after 5 minutes
* the **Send test** button and the delivery log show whether a channel works
* passwords and tokens are stored but never shown again; leave the field empty to keep them

### Log analysis with an LLM

The *Log analysis (LLM)* task takes the log files the *Log files* task collected in a period
(default 24 h), merges repeated lines of overlapping collections, keeps the newest lines within
a size limit and asks the configured model for a verdict: severity (ok / warning / critical), a
summary and findings with quoted evidence and a recommendation. The verdict is shown in the
server's **Analysis** tab and becomes a status issue (`log_analysis`, mutable like any other).
It does not connect to the server.

Configure it under **Settings → LLM**: provider *Anthropic* (Messages API, default model
`claude-opus-5-5`, structured JSON output, server-side refusal fallback) or any
*OpenAI-compatible* endpoint (e.g. a local LM Studio, Ollama or vLLM – keeps data on your
network; LM Studio: enable *Serve on Local Network* and use `http://<host>:1234/v1`), base URL,
model, API key (stored in the database, never returned by the API), effort, size limits and
timeout; *Query models* fetches the models the provider offers (Anthropic Models API or the
OpenAI-compatible `/models`) and turns the model field into a dropdown; *Test connection*
checks the unsaved values. By default only lines flagged as errors or
warnings are sent. **Log lines are sent to the configured provider** – choose it accordingly. The
prompt treats log content as untrusted data (instructions in log lines are not followed).

`make target` starts a disposable Debian SSH server on `127.0.0.1:2222` (user/password
`symo`/`symo`, sudo allowed) to try the app end-to-end. Note: inside rootless containers
`ping` is not permitted, so the network task fails there with a clear message; use a TCP
port check (`check_port`) or a real host. For testing the server update, build the target
from an old point release so that updates are outstanding, and run the real upgrade test:

```bash
podman build --build-arg BASE=docker.io/library/debian:12.0-slim -t localhost/symoi-testtarget:outdated testenv
podman run -d --rm --name symoi-target -p 127.0.0.1:2222:22 localhost/symoi-testtarget:outdated
SYMO_TEST_TARGET=127.0.0.1:2222:symo:symo make test-backend
```

The web server, cleanup and capability detection test needs a prepared target: it installs
nginx (TLS certificate valid for 10 days) and Apache, the Proxmox VE / pfSense / OPNsense stub
commands from `testenv/stubs/`, old temp files and a fake package in the apt cache – only
ever on the disposable container:

```bash
podman cp testenv symoi-target:/tmp/testenv
podman exec symoi-target sh /tmp/testenv/prepare-test-target.sh
SYMO_TEST_TARGET=127.0.0.1:2222:symo:symo SYMO_TEST_TARGET_PREPARED=1 make test-backend
```

The Proxmox VE, pfSense and OPNsense playbooks are additionally tested locally against the
same stubs (put on `PATH` through the test-only `symo_env` variable).

## Troubleshooting

* **`Failed to resolve import "…"` in the browser after a `git pull`** – new frontend packages
  were added. `scripts/run.sh`, `make test` and `make build` reinstall `frontend/node_modules`
  automatically whenever `package-lock.json` changed (`scripts/lib/node.sh`); when starting
  Vite by hand, run `npm ci` in `frontend/` first.

* **Upgrading from SymoAI (≤ 0.0.18)** – the app was renamed to Symoi. `scripts/run.sh` keeps
  using the existing database volume (`<project>_symoai-pg`). The defaults for the compose
  project and database name are now `symoi`; a `config.yaml` created from the old example
  still sets `project: symoai` and `name: symoai` and keeps working unchanged – if you removed
  those settings, add them back to keep using the old database.

* **Many `ssh-agent` (or other) processes on a monitored host** – Ansible starts a
  non-interactive shell over SSH for every task, and bash reads `~/.bashrc` for those too.
  A line like `eval $(ssh-agent -s)` there starts a new agent on every connection. Only
  start it in interactive shells and reuse a running agent, e.g.
  `if [[ $- == *i* ]]; then …; fi`. Symoi uses Ansible pipelining to keep the number of
  connections per task low.
* **Stuck runs** – each playbook run is limited by `RUN_TIMEOUT_SECS`; package manager
  commands additionally have a timeout on the server. On timeout or backend shutdown
  (Ctrl-C / SIGTERM) the whole `ansible-playbook` process tree is terminated. After a
  `kill -9` of the backend, leftover processes have to be killed manually.

## Security notes

* Server passwords, private SSH keys and the LLM API key are stored **in plain text** in PostgreSQL; protect
  the database accordingly (encryption at rest with a master key is a sensible next step).
* The log analysis sends collected log lines to the configured LLM provider; use a local
  OpenAI-compatible server if logs must not leave your network.
  The API never returns them.
* Host key checking is **off by default** for convenience (`SYMO_HOST_KEY_CHECKING=true`
  to enforce it). Passwords are passed to Ansible via a 0600 inventory file, not the command line.
* Task parameters are validated against a per-kind whitelist, so no arbitrary Ansible
  variables can be injected.
* Every API call except `/api/health`, `/api/version` and the login needs a session; the
  permissions per role are one table in `backend/src/auth.rs` (a test makes sure every route is
  listed). Changing requests need a JSON body or the `X-Symoi` header (CSRF protection).
  Passwords are stored as argon2id hashes, sessions as SHA-256 hashes of the cookie token.
* The **console** gives operators an interactive shell with the server's stored login (and
  `sudo -i` if allowed there). The WebSocket only accepts requests whose `Origin` matches the
  host (no cross-site use of the session cookie); sessions are audited and time out when idle.
* The **configuration export** includes all secrets by default – admins only.
* **Own playbooks** (`backend.custom_playbooks`, default `true`): admins can store any
  playbook and so run any command on the monitored servers (with sudo if enabled)
  **and on the Symoi host** (`delegate_to: localhost`, as the backend user). Set
  `custom_playbooks: false` to allow only the built-in playbooks; tasks with a stored playbook
  then fail instead of running it.

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
* MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option. Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.
