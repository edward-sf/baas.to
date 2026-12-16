-- +goose Up
-- Initial provider-agnostic multi-tenant PostgreSQL 16+ schema for Bronze (v0.1.0).
-- Executed by bronze_migrator (table owner); runtime API and workers connect as bronze_app (NOBYPASSRLS).

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.prevent_append_only_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION 'table %.% is strictly append-only; % is prohibited', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
    USING ERRCODE = '55000';
END;
$$;
-- +goose StatementEnd

-- 1. Tenants: logical multi-tenant isolation boundary (scoped across sandbox and live environments).
-- Runtime bronze_app has SELECT-only access so sandbox sessions cannot suspend live tenants or self-unsuspend.
CREATE TABLE public.tenants (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL CHECK (char_length(trim(name)) > 0),
  slug TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;

CREATE POLICY tenants_tenant_isolation ON public.tenants
  FOR SELECT
  TO bronze_app
  USING (
    id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND NULLIF(current_setting('app.environment', true), '') IN ('sandbox', 'live')
  );

-- Control-plane / bootstrap access for bronze_migrator (tenant provisioning, status changes, and SECURITY DEFINER lookups).
CREATE POLICY tenants_migrator_admin ON public.tenants
  FOR ALL
  TO bronze_migrator
  USING (true)
  WITH CHECK (true);

REVOKE ALL ON TABLE public.tenants FROM PUBLIC;
GRANT SELECT ON TABLE public.tenants TO bronze_app;

-- 2. API Keys: per-key salted hashes with unique public prefixes, explicit scopes, and env-aligned prefixes.
CREATE TABLE public.api_keys (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  name TEXT NOT NULL CHECK (char_length(trim(name)) > 0),
  key_prefix TEXT NOT NULL UNIQUE CHECK (key_prefix ~ '^brz_(live|test)_[a-zA-Z0-9]{4,16}$'),
  key_salt BYTEA NOT NULL CHECK (octet_length(key_salt) >= 16),
  key_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(key_hash) = 32),
  scopes TEXT[] NOT NULL CHECK (
    cardinality(scopes) > 0
    AND scopes <@ ARRAY['admin', 'read', 'ingest', 'replay']::TEXT[]
  ),
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT api_keys_env_prefix_match CHECK (
    (environment = 'live' AND starts_with(key_prefix, 'brz_live_'))
    OR (environment = 'sandbox' AND starts_with(key_prefix, 'brz_test_'))
  )
);

CREATE INDEX idx_api_keys_tenant_env ON public.api_keys (tenant_id, environment, created_at DESC);

ALTER TABLE public.api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.api_keys FORCE ROW LEVEL SECURITY;

CREATE POLICY api_keys_tenant_isolation ON public.api_keys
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

CREATE POLICY api_keys_bootstrap_select ON public.api_keys
  FOR SELECT
  TO bronze_migrator
  USING (true);

REVOKE ALL ON TABLE public.api_keys FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE public.api_keys TO bronze_app;

-- 3. Sources: inbound provider webhook endpoints with AES-256-GCM encrypted dual signing secrets.
CREATE TABLE public.sources (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  name TEXT NOT NULL CHECK (char_length(trim(name)) > 0),
  provider TEXT NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_]{1,63}$'),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'disabled')),
  signing_secret_ciphertext BYTEA NOT NULL CHECK (octet_length(signing_secret_ciphertext) > 0),
  key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
  secondary_secret_ciphertext BYTEA CHECK (
    secondary_secret_ciphertext IS NULL OR octet_length(secondary_secret_ciphertext) > 0
  ),
  secondary_key_version INTEGER CHECK (
    secondary_key_version IS NULL OR secondary_key_version > 0
  ),
  secret_rotated_at TIMESTAMPTZ,
  replay_window_seconds INTEGER NOT NULL DEFAULT 300 CHECK (
    replay_window_seconds > 0 AND replay_window_seconds <= 86400
  ),
  config JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(config) = 'object'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT sources_secondary_secret_version_pair CHECK (
    (secondary_secret_ciphertext IS NULL) = (secondary_key_version IS NULL)
  ),
  CONSTRAINT sources_tenant_env_id_unique UNIQUE (tenant_id, environment, id)
);

CREATE INDEX idx_sources_tenant_env ON public.sources (tenant_id, environment, created_at DESC);

ALTER TABLE public.sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sources FORCE ROW LEVEL SECURITY;

CREATE POLICY sources_tenant_isolation ON public.sources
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

CREATE POLICY sources_bootstrap_select ON public.sources
  FOR SELECT
  TO bronze_migrator
  USING (true);

REVOKE ALL ON TABLE public.sources FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE public.sources TO bronze_app;

-- 4. Raw Event Dedup: narrow, unpartitioned global idempotency index.
-- Keeps global deduplication safe even when raw_events is range-partitioned by created_at.
CREATE TABLE public.raw_event_dedup (
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  source_id UUID NOT NULL,
  external_event_id TEXT NOT NULL CHECK (char_length(trim(external_event_id)) > 0),
  raw_event_id UUID NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, source_id, external_event_id),
  CONSTRAINT fk_raw_event_dedup_source
    FOREIGN KEY (tenant_id, environment, source_id)
    REFERENCES public.sources (tenant_id, environment, id)
    ON DELETE RESTRICT
);

CREATE INDEX idx_raw_event_dedup_received_at ON public.raw_event_dedup (received_at);

ALTER TABLE public.raw_event_dedup ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.raw_event_dedup FORCE ROW LEVEL SECURITY;

CREATE POLICY raw_event_dedup_tenant_isolation ON public.raw_event_dedup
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

REVOKE ALL ON TABLE public.raw_event_dedup FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.raw_event_dedup TO bronze_app;

-- 5. Raw Events: strictly append-only archive of verified inbound webhooks.
-- Uses application-generated UUIDv7 and partition-ready composite PK (created_at, id).
CREATE TABLE public.raw_events (
  id UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  source_id UUID NOT NULL,
  external_event_id TEXT NOT NULL CHECK (char_length(trim(external_event_id)) > 0),
  provider TEXT NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_]{1,63}$'),
  provider_event_type TEXT NOT NULL DEFAULT '',
  headers JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(headers) = 'object'),
  payload BYTEA NOT NULL CHECK (octet_length(payload) > 0),
  payload_sha256 BYTEA NOT NULL CHECK (octet_length(payload_sha256) = 32),
  content_type TEXT NOT NULL DEFAULT 'application/json',
  request_id TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (created_at, id),
  CONSTRAINT fk_raw_events_source
    FOREIGN KEY (tenant_id, environment, source_id)
    REFERENCES public.sources (tenant_id, environment, id)
    ON DELETE RESTRICT
);

CREATE INDEX idx_raw_events_tenant_env_created
  ON public.raw_events (tenant_id, environment, created_at DESC, id DESC);
CREATE INDEX idx_raw_events_tenant_env_id
  ON public.raw_events (tenant_id, environment, id);
CREATE INDEX idx_raw_events_source_external_id
  ON public.raw_events (tenant_id, environment, source_id, external_event_id);

CREATE TRIGGER trg_raw_events_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.raw_events
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.raw_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.raw_events FORCE ROW LEVEL SECURITY;

CREATE POLICY raw_events_tenant_isolation ON public.raw_events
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

REVOKE ALL ON TABLE public.raw_events FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.raw_events TO bronze_app;

-- 6. Narrow SECURITY DEFINER pre-auth bootstrap functions (locked search_path = pg_catalog, public, pg_temp).
-- Allows bronze_app to resolve tenant context before RLS session variables can be set, without BYPASSRLS.

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.resolve_source_context(p_source_id UUID)
RETURNS TABLE (
  source_id UUID,
  tenant_id UUID,
  environment TEXT,
  provider TEXT,
  status TEXT,
  signing_secret_ciphertext BYTEA,
  key_version INTEGER,
  secondary_secret_ciphertext BYTEA,
  secondary_key_version INTEGER,
  replay_window_seconds INTEGER,
  config JSONB,
  updated_at TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT
    s.id AS source_id,
    s.tenant_id,
    s.environment,
    s.provider,
    s.status,
    s.signing_secret_ciphertext,
    s.key_version,
    s.secondary_secret_ciphertext,
    s.secondary_key_version,
    s.replay_window_seconds,
    s.config,
    s.updated_at
  FROM public.sources s
  INNER JOIN public.tenants t ON t.id = s.tenant_id
  WHERE s.id = p_source_id
    AND s.status = 'active'
    AND t.status = 'active'
  LIMIT 1;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION public.resolve_source_context(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_source_context(UUID) TO bronze_app, bronze_migrator;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.authenticate_api_key(p_key_prefix TEXT)
RETURNS TABLE (
  api_key_id UUID,
  tenant_id UUID,
  environment TEXT,
  key_salt BYTEA,
  key_hash BYTEA,
  scopes TEXT[],
  expires_at TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT
    k.id AS api_key_id,
    k.tenant_id,
    k.environment,
    k.key_salt,
    k.key_hash,
    k.scopes,
    k.expires_at
  FROM public.api_keys k
  INNER JOIN public.tenants t ON t.id = k.tenant_id
  WHERE k.key_prefix = p_key_prefix
    AND k.revoked_at IS NULL
    AND (k.expires_at IS NULL OR k.expires_at > pg_catalog.now())
    AND t.status = 'active'
  LIMIT 1;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION public.authenticate_api_key(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.authenticate_api_key(TEXT) TO bronze_app, bronze_migrator;

-- +goose Down
DROP FUNCTION IF EXISTS public.authenticate_api_key(TEXT);
DROP FUNCTION IF EXISTS public.resolve_source_context(UUID);
DROP TABLE IF EXISTS public.raw_events;
DROP TABLE IF EXISTS public.raw_event_dedup;
DROP TABLE IF EXISTS public.sources;
DROP TABLE IF EXISTS public.api_keys;
DROP TABLE IF EXISTS public.tenants;
DROP FUNCTION IF EXISTS public.prevent_append_only_mutation();
