#!/usr/bin/env bash
# A second, isolated Symoi instance for testing (config.test.yaml): its own
# database container, backend (:8081) and Vite dev server (:5174). Browser and
# API tests against it never touch the real installation.
#
# Usage: scripts/test-env.sh start|stop|status|reset|logs
#   start   database + backend + Vite (like scripts/run.sh start --mode dev --detach)
#   stop    stop everything (the database volume is kept)
#   reset   stop and wipe the test database (fresh instance on the next start)
#   status  what is running
#   logs    follow the logs
#
# Browser tests against it:  SYMO_CONFIG=config.test.yaml make test-e2e SYMO_E2E_URL=http://127.0.0.1:5174
# API tests:                 TEST_DATABASE_URL=postgres://symo:symo-test@127.0.0.1:55434/symoi cargo test --test api
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export SYMO_CONFIG="$ROOT/config.test.yaml"
RUN_DIR="$ROOT/.run-test"

case "${1:-}" in
    start)
        exec "$ROOT/scripts/run.sh" start --mode dev --detach
        ;;
    stop)
        exec "$ROOT/scripts/run.sh" stop
        ;;
    status)
        exec "$ROOT/scripts/run.sh" status
        ;;
    logs)
        exec "$ROOT/scripts/run.sh" logs
        ;;
    reset)
        "$ROOT/scripts/run.sh" stop >/dev/null 2>&1 || true
        # the test database is a volume of the symoi-test compose project
        if command -v podman >/dev/null; then
            podman volume rm -f symoi-test_symoi-pg 2>/dev/null || podman volume rm -f symoi-test_db-data 2>/dev/null || true
        fi
        rm -rf "$RUN_DIR"
        echo "test instance reset – scripts/test-env.sh start creates a fresh database"
        ;;
    ""|-h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
esac
