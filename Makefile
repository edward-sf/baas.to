BINARY_NAME := baas
BIN_DIR := bin
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILD_DATE ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w \
	-X github.com/edward-sf/baas.to/internal/buildinfo.Version=$(VERSION) \
	-X github.com/edward-sf/baas.to/internal/buildinfo.Commit=$(COMMIT) \
	-X github.com/edward-sf/baas.to/internal/buildinfo.BuildDate=$(BUILD_DATE)

OPENAPI_FILE := api/openapi.json

.PHONY: help build run-serve run-worker lint fmt fmt-check test test-race sqlc migrate-up migrate-down openapi openapi-check gitleaks dev-up dev-up-cache dev-down clean

help: ## Show available make targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

build: ## Build the single baas Go binary (Node-free default)
	@mkdir -p $(BIN_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY_NAME) ./cmd/baas

run-serve: ## Run the API server locally
	go run ./cmd/baas serve

run-worker: ## Run the River worker locally
	go run ./cmd/baas worker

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

sqlc: ## Regenerate type-safe Go code from db/queries via sqlc
	sqlc generate

migrate-up: ## Apply goose and River database migrations (requires BAAS_MIGRATOR_DATABASE_URL)
	go run ./cmd/baas migrate up

migrate-down: ## Roll back the latest goose database migration (requires BAAS_MIGRATOR_DATABASE_URL)
	go run ./cmd/baas migrate down

openapi: ## Regenerate api/openapi.json from Huma route definitions
	@mkdir -p $(dir $(OPENAPI_FILE))
	go run ./cmd/baas openapi --out $(OPENAPI_FILE)

openapi-check: ## Verify api/openapi.json matches the current Huma OpenAPI 3.1 spec
	@set -eu; \
	tmp="$$(mktemp)"; \
	trap 'rm -f "$$tmp"' EXIT; \
	go run ./cmd/baas openapi --out "$$tmp" && \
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
