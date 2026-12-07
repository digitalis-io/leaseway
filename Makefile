.DEFAULT_GOAL := help
.PHONY: help ui build run image run-image web-dev web-mock start-dev stop-dev reset-dev dev-logs \
        vet test bdd isolation typecheck e2e check clean

COMPOSE    ?= docker compose
VAULT_ADDR ?= http://127.0.0.1:8200
LISTEN     ?= 127.0.0.1:8080
IMAGE      ?= leaseway:dev

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-z0-9-]+:.*## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# Build

ui: ## Build the web app
	cd web && pnpm install --frozen-lockfile && pnpm build

build: ui ## Build bin/leaseway with the web app embedded
	go build -tags ui -o bin/leaseway ./cmd/leaseway

image: ## Build the container image
	docker build --load -t $(IMAGE) .

# Run

run: build ## Run bin/leaseway against VAULT_ADDR (cqlai and psql must be on PATH)
	LEASEWAY_VAULT_ADDR=$(VAULT_ADDR) LEASEWAY_LISTEN=$(LISTEN) LEASEWAY_AUTH_MOUNTS=$${LEASEWAY_AUTH_MOUNTS:-userpass} ./bin/leaseway

run-image: ## Rebuild and run the image beside the dev stack on :8080
	$(COMPOSE) --profile app up -d --build leaseway

web-dev: ## Vite dev server on :5173, proxying to a running Leaseway
	cd web && pnpm dev

web-mock: ## Vite dev server on :5173 with a mock backend, no Vault needed
	cd web && pnpm dev:mock

# Dev stack: OpenBao, Cassandra (plain and mutual TLS) and PostgreSQL on loopback

start-dev: ## Start and configure the dev stack (login alice / alice-dev-password)
	dev/certs.sh
	$(COMPOSE) up -d --wait
	dev/init.sh

stop-dev: ## Stop the dev stack and the image, and drop its data
	$(COMPOSE) --profile app down -v

reset-dev: stop-dev start-dev ## Recreate the dev stack from scratch

dev-logs: ## Follow the dev stack logs
	$(COMPOSE) --profile app logs -f

# Checks

vet: ## go vet
	go vet ./...

test: ## Go unit tests
	go test -race -count=1 ./...

bdd: ## Go BDD scenarios
	go test -race -count=1 -tags bdd ./tests/bdd/...

# Console isolation needs root, so these tests skip on a laptop or a CI runner.
# Run them in a container with only the capabilities the server is given.
GO_IMAGE ?= golang:$(shell awk '/^go /{print $$2}' go.mod)-alpine

isolation: ## Console isolation tests as root with the server's four capabilities (Docker)
	docker run --rm --user 0:0 --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add KILL \
	  --security-opt no-new-privileges -e GOCACHE=/tmp/gocache -e GOFLAGS=-mod=readonly -e GOPROXY=off \
	  -v "$(CURDIR)":/src:ro -v "$$(go env GOMODCACHE)":/go/pkg/mod:ro -w /src $(GO_IMAGE) \
	  go test -count=1 ./internal/console/

typecheck: ## TypeScript check
	cd web && pnpm typecheck

e2e: ## Browser scenarios (Playwright)
	cd web && pnpm e2e

check: vet test bdd isolation typecheck e2e ## Everything

clean: ## Remove build output
	rm -rf bin web/dist
