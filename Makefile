# Symoi – entry points. The logic lives in scripts/*.sh; pass extra options
# with ARGS, e.g.   make run ARGS="--mode host -d"   or   make clean ARGS=--dry-run
# `make` / `make help` lists all targets.
# Settings (ports, passwords, …) come from config.yaml – see config.example.yaml.

ARGS ?=
# reads config.yaml (and environment overrides)
CONFIG = python3 scripts/lib/config.py get

.DEFAULT_GOAL := help
.PHONY: help install-deps build build-debug build-test \
        run run-release run-host run-containers db stop status logs service-install service-uninstall \
        clean distclean config test test-backend test-frontend test-e2e test-env test-env-stop test-env-reset test-config lint-playbooks target target-stop profile-db profile-db-drop

help:              ## list all targets
	@echo "Symoi – make targets (extra options: ARGS=\"...\")"
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  make %-16s %s\n", $$1, $$2}'

# ---- scripts/install-deps.sh ------------------------------------------------
install-deps:      ## install OS packages + ansible-core into .venv (scripts/install-deps.sh)
	scripts/install-deps.sh $(ARGS)

# ---- scripts/build.sh -------------------------------------------------------
build:             ## release build of frontend + backend (scripts/build.sh)
	scripts/build.sh $(ARGS)

build-debug:       ## debug build (scripts/build.sh --debug)
	scripts/build.sh --debug $(ARGS)

build-test:        ## build and run all tests (scripts/build.sh --test)
	scripts/build.sh --test $(ARGS)

# ---- scripts/run.sh ---------------------------------------------------------
run:               ## start: DB container + backend + Vite dev server (scripts/run.sh start)
	scripts/run.sh start $(ARGS)

run-release:       ## start: DB container + release backend serving the built UI
	scripts/run.sh start --release $(ARGS)

run-host:          ## start everything on the system, no containers (--mode host)
	scripts/run.sh start --mode host $(ARGS)

run-containers:    ## start db, backend, frontend as containers (--mode containers)
	scripts/run.sh start --mode containers $(ARGS)

db:                ## start only the database (scripts/run.sh start --db-only)
	scripts/run.sh start --db-only $(ARGS)

stop:              ## stop everything started by run.sh (scripts/run.sh stop)
	scripts/run.sh stop

status:            ## show what is running (scripts/run.sh status)
	scripts/run.sh status

logs:              ## follow the logs (scripts/run.sh logs)
	scripts/run.sh logs

# ---- scripts/install-systemd.sh ---------------------------------------------
service-install:   ## systemd user service, started at boot (ARGS = run.sh options, e.g. --release)
	scripts/install-systemd.sh install $(ARGS)

service-uninstall: ## remove the systemd user service
	scripts/install-systemd.sh uninstall

user:              ## manage user accounts: ARGS="list | add NAME ROLE | reset-password NAME | delete NAME"
	scripts/user.sh $(ARGS)

# ---- scripts/cleanup.sh -----------------------------------------------------
clean:             ## remove build artifacts (scripts/cleanup.sh)
	scripts/cleanup.sh $(ARGS)

distclean:         ## also container images and .venv (scripts/cleanup.sh --all)
	scripts/cleanup.sh --all $(ARGS)

# ---- configuration ----------------------------------------------------------
config:            ## create config.yaml if missing, validate it and show the effective settings
	@[ -f config.yaml ] || { cp config.example.yaml config.yaml; chmod 600 config.yaml; echo "created config.yaml from config.example.yaml"; }
	@python3 scripts/lib/config.py check config.yaml && echo "config.yaml is valid"
	@python3 scripts/lib/config.py shell config.yaml | sed -e 's/^export //' -e "s/^\(SYMO_DB_PASSWORD=\).*/\1********/" \
		-e "s#^\(DATABASE_URL=postgres://[^:]*:\)[^@]*@#\1****@#" -e "s#^\(SYMO_DB_URL_CONTAINER=postgres://[^:]*:\)[^@]*@#\1****@#"

# ---- tests (scripts/test.sh) ---------------------------------------------------
test:              ## run all tests (API test: set testing.database_url in config.yaml)
	scripts/test.sh all $(ARGS)

test-backend:      ## unit, playbook, process and API tests
	scripts/test.sh backend $(ARGS)

test-frontend:     ## frontend unit tests (vitest)
	scripts/test.sh frontend

test-e2e:          ## browser smoke tests (Playwright) against the RUNNING app (SYMO_E2E_URL, default :5173)
	cd frontend && npx playwright test $(ARGS)

test-env:          ## isolated test instance: own DB, backend :8081, Vite :5174 (scripts/test-env.sh)
	scripts/test-env.sh start

test-env-stop:     ## stop the isolated test instance
	scripts/test-env.sh stop

test-env-reset:    ## stop the test instance and wipe its database
	scripts/test-env.sh reset

test-config:       ## tests of the config loader and the scripts
	scripts/test.sh config

lint-playbooks:    ## ansible syntax check of all playbooks
	scripts/test.sh playbooks

# ---- test target ------------------------------------------------------------
SNMP_PORT ?= 1161
target:            ## disposable Debian SSH server on 127.0.0.1:<testing.target_port> (symo/symo), SNMP on udp 127.0.0.1:$(SNMP_PORT)
	podman build -t localhost/symoi-testtarget testenv
	podman run -d --rm --name symoi-target -p 127.0.0.1:$$($(CONFIG) testing.target_port):22 -p 127.0.0.1:$(SNMP_PORT):161/udp localhost/symoi-testtarget

target-stop:       ## remove the disposable SSH server
	podman rm -f symoi-target

# ---- scripts/profile-db.sh --------------------------------------------------
profile-db:        ## throw-away DB with 30 days of synthetic history (ARGS="--days N")
	scripts/profile-db.sh create $(ARGS)

profile-db-drop:   ## drop the profiling database
	scripts/profile-db.sh drop $(ARGS)
