-- +goose Up
-- Allow resolve_source_context to return paused sources so POST /v1/ingest/{source_id}
-- can deterministically reply 503 Service Unavailable (Retry-After) for paused sources
-- while still failing closed (404) for disabled sources and suspended tenants.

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
    AND s.status IN ('active', 'paused')
    AND t.status = 'active'
  LIMIT 1;
$$;
-- +goose StatementEnd

-- +goose Down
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
