-- +goose Up
-- Downstream webhook routes, strictly append-only delivery_attempts (UUIDv7, partition-ready),
-- and atomic dead_letter_events (v0.3.0 / Issue #12).
-- Executed by bronze_migrator (table owner); runtime API and workers connect as bronze_app (NOBYPASSRLS).

-- 1. Routes: downstream fan-out webhook destinations with AES-256-GCM encrypted signing secrets,
-- declarative filter rules, retry policy, rate limits, and circuit-breaker configuration.
CREATE TABLE public.routes (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  name TEXT NOT NULL CHECK (char_length(trim(name)) > 0 AND char_length(name) <= 128),
  target_url TEXT NOT NULL CHECK (
    char_length(trim(target_url)) > 0
    AND char_length(target_url) <= 2048
    AND target_url ~ '^https?://'
  ),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'disabled')),
  payload_format TEXT NOT NULL DEFAULT 'canonical' CHECK (payload_format IN ('canonical', 'raw', 'both')),
  filter JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(filter) = 'object'),
  headers JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(headers) = 'object'),
  signing_secret_ciphertext BYTEA NOT NULL CHECK (octet_length(signing_secret_ciphertext) > 0),
  key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
  secondary_secret_ciphertext BYTEA CHECK (
    secondary_secret_ciphertext IS NULL OR octet_length(secondary_secret_ciphertext) > 0
  ),
  secondary_key_version INTEGER CHECK (
    secondary_key_version IS NULL OR secondary_key_version > 0
  ),
  secret_rotated_at TIMESTAMPTZ,
  max_attempts INTEGER NOT NULL DEFAULT 8 CHECK (max_attempts >= 1 AND max_attempts <= 25),
  timeout_ms INTEGER NOT NULL DEFAULT 10000 CHECK (timeout_ms >= 500 AND timeout_ms <= 60000),
  backoff_initial_ms INTEGER NOT NULL DEFAULT 1000 CHECK (backoff_initial_ms >= 100 AND backoff_initial_ms <= 300000),
  backoff_max_ms INTEGER NOT NULL DEFAULT 3600000 CHECK (backoff_max_ms >= backoff_initial_ms AND backoff_max_ms <= 86400000),
  rate_limit_per_sec INTEGER NOT NULL DEFAULT 0 CHECK (rate_limit_per_sec >= 0 AND rate_limit_per_sec <= 100000),
  rate_limit_burst INTEGER NOT NULL DEFAULT 0 CHECK (rate_limit_burst >= 0 AND rate_limit_burst <= 100000),
  circuit_breaker_enabled BOOLEAN NOT NULL DEFAULT true,
  circuit_breaker_failure_threshold INTEGER NOT NULL DEFAULT 5 CHECK (
    circuit_breaker_failure_threshold >= 1 AND circuit_breaker_failure_threshold <= 1000
  ),
  circuit_breaker_open_seconds INTEGER NOT NULL DEFAULT 60 CHECK (
    circuit_breaker_open_seconds >= 5 AND circuit_breaker_open_seconds <= 86400
  ),
  circuit_breaker_half_open_max_requests INTEGER NOT NULL DEFAULT 1 CHECK (
    circuit_breaker_half_open_max_requests >= 1 AND circuit_breaker_half_open_max_requests <= 100
  ),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT routes_secondary_secret_version_pair CHECK (
    (secondary_secret_ciphertext IS NULL) = (secondary_key_version IS NULL)
  ),
  CONSTRAINT routes_rate_limit_burst_consistency CHECK (
    (rate_limit_per_sec = 0 AND rate_limit_burst = 0)
    OR (rate_limit_per_sec > 0 AND rate_limit_burst >= 1)
  ),
  CONSTRAINT routes_live_https_only CHECK (
    environment <> 'live' OR starts_with(target_url, 'https://')
  ),
  CONSTRAINT routes_tenant_env_id_unique UNIQUE (tenant_id, environment, id)
);

CREATE INDEX idx_routes_tenant_env_created
  ON public.routes (tenant_id, environment, created_at DESC, id DESC);
CREATE INDEX idx_routes_tenant_env_status
  ON public.routes (tenant_id, environment, status, created_at DESC, id DESC);

ALTER TABLE public.routes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.routes FORCE ROW LEVEL SECURITY;

CREATE POLICY routes_tenant_isolation ON public.routes
  FOR ALL
  TO bronze_app
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND environment = NULLIF(current_setting('app.environment', true), '')
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND environment = NULLIF(current_setting('app.environment', true), '')
  );

REVOKE ALL ON TABLE public.routes FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.routes TO bronze_app;

-- 2. Delivery Attempts: strictly append-only trace log of outbound webhook delivery attempts.
-- Uses application-generated UUIDv7 and partition-ready composite PK (created_at, id).
CREATE TABLE public.delivery_attempts (
  id UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  route_id UUID NOT NULL,
  canonical_event_id UUID NOT NULL,
  delivery_id UUID NOT NULL,
  idempotency_key TEXT NOT NULL CHECK (char_length(trim(idempotency_key)) > 0 AND char_length(idempotency_key) <= 255),
  attempt_number INTEGER NOT NULL CHECK (attempt_number >= 1),
  status TEXT NOT NULL CHECK (status IN ('succeeded', 'failed', 'rate_limited', 'circuit_open')),
  http_status INTEGER CHECK (http_status IS NULL OR (http_status >= 100 AND http_status <= 599)),
  latency_ms INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
  error_code TEXT NOT NULL DEFAULT '' CHECK (char_length(error_code) <= 64),
  error_message TEXT NOT NULL DEFAULT '' CHECK (char_length(error_message) <= 1024),
  response_snippet TEXT NOT NULL DEFAULT '' CHECK (char_length(response_snippet) <= 8192),
  is_replay BOOLEAN NOT NULL DEFAULT false,
  PRIMARY KEY (created_at, id),
  CONSTRAINT delivery_attempts_tenant_env_key_unique UNIQUE (tenant_id, environment, created_at, id),
  CONSTRAINT fk_delivery_attempts_route
    FOREIGN KEY (tenant_id, environment, route_id)
    REFERENCES public.routes (tenant_id, environment, id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_delivery_attempts_canonical_event
    FOREIGN KEY (tenant_id, environment, canonical_event_id)
    REFERENCES public.canonical_events (tenant_id, environment, id)
    ON DELETE RESTRICT
);

CREATE INDEX idx_delivery_attempts_tenant_env_created
  ON public.delivery_attempts (tenant_id, environment, created_at DESC, id DESC);
CREATE INDEX idx_delivery_attempts_tenant_env_id
  ON public.delivery_attempts (tenant_id, environment, id);
CREATE INDEX idx_delivery_attempts_tenant_env_route
  ON public.delivery_attempts (tenant_id, environment, route_id, created_at DESC, id DESC);
CREATE INDEX idx_delivery_attempts_tenant_env_status
  ON public.delivery_attempts (tenant_id, environment, status, created_at DESC, id DESC);
CREATE INDEX idx_delivery_attempts_tenant_env_event
  ON public.delivery_attempts (tenant_id, environment, canonical_event_id, created_at DESC, id DESC);

CREATE TRIGGER trg_delivery_attempts_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.delivery_attempts
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.delivery_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.delivery_attempts FORCE ROW LEVEL SECURITY;

CREATE POLICY delivery_attempts_tenant_isolation ON public.delivery_attempts
  FOR ALL
  TO bronze_app
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND environment = NULLIF(current_setting('app.environment', true), '')
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND environment = NULLIF(current_setting('app.environment', true), '')
  );

REVOKE ALL ON TABLE public.delivery_attempts FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.delivery_attempts TO bronze_app;

-- 3. Dead-Letter Events: atomic durable DLQ independent of River job retention.
-- Tracks resolution lifecycle (open | replayed | ignored) and replay audit metadata.
CREATE TABLE public.dead_letter_events (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  route_id UUID NOT NULL,
  canonical_event_id UUID NOT NULL,
  last_attempt_id UUID,
  last_attempt_created_at TIMESTAMPTZ,
  reason TEXT NOT NULL CHECK (
    reason IN (
      'max_attempts_exhausted',
      'non_retryable_4xx',
      'circuit_open',
      'ssrf_blocked',
      'redirect_blocked',
      'payload_error',
      'worker_panic'
    )
  ),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'replayed', 'ignored')),
  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  last_http_status INTEGER CHECK (last_http_status IS NULL OR (last_http_status >= 100 AND last_http_status <= 599)),
  last_error TEXT NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 1024),
  replay_count INTEGER NOT NULL DEFAULT 0 CHECK (replay_count >= 0),
  replayed_at TIMESTAMPTZ,
  resolved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT dead_letter_events_last_attempt_pair CHECK (
    (last_attempt_id IS NULL) = (last_attempt_created_at IS NULL)
  ),
  CONSTRAINT dead_letter_events_scope_route_event_unique UNIQUE (tenant_id, environment, route_id, canonical_event_id),
  CONSTRAINT fk_dead_letter_events_route
    FOREIGN KEY (tenant_id, environment, route_id)
    REFERENCES public.routes (tenant_id, environment, id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_dead_letter_events_canonical_event
    FOREIGN KEY (tenant_id, environment, canonical_event_id)
    REFERENCES public.canonical_events (tenant_id, environment, id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_dead_letter_events_last_attempt
    FOREIGN KEY (tenant_id, environment, last_attempt_created_at, last_attempt_id)
    REFERENCES public.delivery_attempts (tenant_id, environment, created_at, id)
    ON DELETE RESTRICT
);

CREATE INDEX idx_dead_letter_events_tenant_env_created
  ON public.dead_letter_events (tenant_id, environment, created_at DESC, id DESC);
CREATE INDEX idx_dead_letter_events_tenant_env_route
  ON public.dead_letter_events (tenant_id, environment, route_id, created_at DESC, id DESC);
CREATE INDEX idx_dead_letter_events_tenant_env_status
  ON public.dead_letter_events (tenant_id, environment, status, created_at DESC, id DESC);
CREATE INDEX idx_dead_letter_events_tenant_env_route_status
  ON public.dead_letter_events (tenant_id, environment, route_id, status, created_at DESC, id DESC);
CREATE INDEX idx_dead_letter_events_tenant_env_event
  ON public.dead_letter_events (tenant_id, environment, canonical_event_id, created_at DESC, id DESC);

CREATE TRIGGER trg_dead_letter_events_no_delete
  BEFORE DELETE OR TRUNCATE ON public.dead_letter_events
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.dead_letter_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.dead_letter_events FORCE ROW LEVEL SECURITY;

CREATE POLICY dead_letter_events_tenant_isolation ON public.dead_letter_events
  FOR ALL
  TO bronze_app
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND environment = NULLIF(current_setting('app.environment', true), '')
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND environment = NULLIF(current_setting('app.environment', true), '')
  );

REVOKE ALL ON TABLE public.dead_letter_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE public.dead_letter_events TO bronze_app;

-- +goose Down
DROP TABLE IF EXISTS public.dead_letter_events;
DROP TABLE IF EXISTS public.delivery_attempts;
DROP TABLE IF EXISTS public.routes;
