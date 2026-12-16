BINARY_NAME := bronze
BIN_DIR := bin
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILD_DATE ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w \
	-X github.com/living-metal/bronze/internal/buildinfo.Version=$(VERSION) \
	-X github.com/living-metal/bronze/internal/buildinfo.Commit=$(COMMIT) \
	-X github.com/living-metal/bronze/internal/buildinfo.BuildDate=$(BUILD_DATE)

OPENAPI_FILE := api/openapi.json

.PHONY: help build run-serve run-worker lint fmt fmt-check test test-race test-rls sqlc sqlc-check migrate-up migrate-down openapi openapi-check gitleaks dev-up dev-up-cache dev-down clean

help: ## Show available make targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

build: ## Build the single bronze Go binary (Node-free default)
	@mkdir -p $(BIN_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY_NAME) ./cmd/bronze

run-serve: ## Run the API server locally
	go run ./cmd/bronze serve

run-worker: ## Run the River worker locally
	go run ./cmd/bronze worker

lint: ## Run golangci-lint across the repository
	golangci-lint run ./...

fmt: ## Format Go files using golangci-lint configured formatters (gofmt + goimports)
	golangci-lint fmt ./...

fmt-check: ## Check Go formatting without modifying files
	golangci-lint fmt --diff ./...

test: ## Run Go unit tests
	go test ./...

test-race: ## Run Go tests with the race detector enabled
	go test -race -count=1 ./...

test-rls: ## Run Postgres RLS, ingestion, ledger, routing & zero-drop worker integration tests as bronze_app
	BRONZE_REQUIRE_DB_TESTS=1 \
	BRONZE_TEST_MIGRATOR_DATABASE_URL=$${BRONZE_TEST_MIGRATOR_DATABASE_URL:-postgres://bronze_migrator:bronze_migrator_dev@127.0.0.1:5432/bronze?sslmode=disable} \
	BRONZE_TEST_APP_DATABASE_URL=$${BRONZE_TEST_APP_DATABASE_URL:-postgres://bronze_app:bronze_app_dev@127.0.0.1:5432/bronze?sslmode=disable} \
	go test -p 1 -race -count=1 -v ./internal/db ./internal/ingest ./internal/queue ./internal/ledger ./internal/routing -run 'Test(RLS|Ingest|ZeroDrop|Ledger|Routing)Integration'

sqlc: ## Regenerate type-safe Go code from db/queries via sqlc
	rm -f internal/db/sqlcgen/*.go
	sqlc generate --no-remote

sqlc-check: ## Verify generated sqlc code matches db/migrations and db/queries (including stale files)
	@set -eu; \
	tmp="$$(mktemp -d)"; \
	trap 'rm -rf "$$tmp"' EXIT; \
	cp sqlc.yaml "$$tmp/sqlc.yaml"; \
	cp -R db "$$tmp/db"; \
	(cd "$$tmp" && sqlc generate --no-remote); \
	diff -ruN internal/db/sqlcgen "$$tmp/internal/db/sqlcgen"

migrate-up: ## Apply goose and River database migrations (requires BRONZE_MIGRATOR_DATABASE_URL)
	go run ./cmd/bronze migrate up

migrate-down: ## Roll back the latest goose database migration (requires BRONZE_MIGRATOR_DATABASE_URL)
	go run ./cmd/bronze migrate down

openapi: ## Regenerate api/openapi.json from Huma route definitions
	@mkdir -p $(dir $(OPENAPI_FILE))
	go run ./cmd/bronze openapi --out $(OPENAPI_FILE)

openapi-check: ## Verify api/openapi.json matches the current Huma OpenAPI 3.1 spec
	@set -eu; \
	tmp="$$(mktemp)"; \
	trap 'rm -f "$$tmp"' EXIT; \
	go run ./cmd/bronze openapi --out "$$tmp" && \
	diff -u $(OPENAPI_FILE) "$$tmp"

gitleaks: ## Run gitleaks secret scan locally
	gitleaks detect --source . --verbose

dev-up: ## Start local PostgreSQL 16 via Docker Compose
	docker compose up -d postgres

dev-up-cache: ## Start local PostgreSQL 16 and optional Valkey cache via Docker Compose
	docker compose --profile cache up -d

dev-down: ## Stop local Docker Compose services
	docker compose --profile cache down

clean: ## Remove build artifacts
	rm -rf $(BIN_DIR) $(BINARY_NAME) coverage.out coverage.html
