-- +goose Up
-- Canonical financial events, strictly append-only ledger entries, and monotonic
-- materialized transaction state projection (v0.2.0 / Issue #10).
-- Executed by bronze_migrator (table owner); runtime API and workers connect as bronze_app (NOBYPASSRLS).

-- Partition-safe tenant/environment-scoped unique key on raw_events (includes partition key created_at)
-- so canonical_events can enforce tenant- and environment-scoped foreign key integrity.
ALTER TABLE public.raw_events
  ADD CONSTRAINT raw_events_tenant_env_key_unique
  UNIQUE (tenant_id, environment, created_at, id);

-- 1. Canonical Events: vendor-neutral normalized financial events (strictly append-only).
-- Enforces UNIQUE (tenant_id, raw_event_id) for at-least-once River worker safety.
CREATE TABLE public.canonical_events (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  source_id UUID NOT NULL,
  raw_event_id UUID NOT NULL,
  raw_event_created_at TIMESTAMPTZ NOT NULL,
  provider TEXT NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_]{1,63}$'),
  provider_event_type TEXT NOT NULL DEFAULT '',
  external_event_id TEXT NOT NULL CHECK (char_length(trim(external_event_id)) > 0),
  event_type TEXT NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'),
  external_object_id TEXT NOT NULL DEFAULT '',
  occurred_at TIMESTAMPTZ NOT NULL,
  data JSONB NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT canonical_events_tenant_raw_event_unique UNIQUE (tenant_id, raw_event_id),
  CONSTRAINT canonical_events_tenant_env_id_unique UNIQUE (tenant_id, environment, id),
  CONSTRAINT fk_canonical_events_source
    FOREIGN KEY (tenant_id, environment, source_id)
    REFERENCES public.sources (tenant_id, environment, id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_canonical_events_raw_event
    FOREIGN KEY (tenant_id, environment, raw_event_created_at, raw_event_id)
    REFERENCES public.raw_events (tenant_id, environment, created_at, id)
    ON DELETE RESTRICT
);

CREATE INDEX idx_canonical_events_tenant_env_occurred
  ON public.canonical_events (tenant_id, environment, occurred_at DESC, id DESC);
CREATE INDEX idx_canonical_events_tenant_env_provider
  ON public.canonical_events (tenant_id, environment, provider, occurred_at DESC, id DESC);
CREATE INDEX idx_canonical_events_tenant_env_type
  ON public.canonical_events (tenant_id, environment, event_type, occurred_at DESC, id DESC);
CREATE INDEX idx_canonical_events_tenant_env_ext_obj
  ON public.canonical_events (tenant_id, environment, external_object_id, occurred_at DESC, id DESC)
  WHERE external_object_id <> '';

CREATE TRIGGER trg_canonical_events_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.canonical_events
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.canonical_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.canonical_events FORCE ROW LEVEL SECURITY;

CREATE POLICY canonical_events_tenant_isolation ON public.canonical_events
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

REVOKE ALL ON TABLE public.canonical_events FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.canonical_events TO bronze_app;

-- 2. Ledger Entries: strictly INSERT-only immutable financial movement & state-transition log.
-- All monetary amounts use exact BIGINT minor units paired with ISO-4217 CHAR(3) currency codes.
CREATE TABLE public.ledger_entries (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  source_id UUID NOT NULL,
  canonical_event_id UUID NOT NULL,
  external_object_id TEXT NOT NULL CHECK (char_length(trim(external_object_id)) > 0),
  entry_type TEXT NOT NULL CHECK (
    entry_type IN ('authorization', 'capture', 'settlement', 'refund', 'dispute', 'fee', 'payout', 'transfer')
  ),
  direction TEXT NOT NULL CHECK (direction IN ('credit', 'debit')),
  amount_minor BIGINT NOT NULL CHECK (amount_minor >= 0),
  currency CHAR(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
  status TEXT NOT NULL CHECK (
    status IN ('pending', 'authorized', 'captured', 'settled', 'failed', 'canceled', 'reversed')
  ),
  occurred_at TIMESTAMPTZ NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT fk_ledger_entries_source
    FOREIGN KEY (tenant_id, environment, source_id)
    REFERENCES public.sources (tenant_id, environment, id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_ledger_entries_canonical_event
    FOREIGN KEY (tenant_id, environment, canonical_event_id)
    REFERENCES public.canonical_events (tenant_id, environment, id)
    ON DELETE RESTRICT
);

CREATE INDEX idx_ledger_entries_tx_lookup
  ON public.ledger_entries (tenant_id, environment, source_id, external_object_id, occurred_at DESC, id DESC);
CREATE INDEX idx_ledger_entries_canonical_event
  ON public.ledger_entries (tenant_id, environment, canonical_event_id);

CREATE TRIGGER trg_ledger_entries_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.ledger_entries
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.ledger_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ledger_entries FORCE ROW LEVEL SECURITY;

CREATE POLICY ledger_entries_tenant_isolation ON public.ledger_entries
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

REVOKE ALL ON TABLE public.ledger_entries FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.ledger_entries TO bronze_app;

-- 3. Transactions: materialized current-state projection per (tenant_id, environment, source_id, external_object_id).
-- Updated atomically under SELECT ... FOR UPDATE with monotonic state-rank guards and cumulative refund/dispute totals.
CREATE TABLE public.transactions (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  source_id UUID NOT NULL,
  provider TEXT NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_]{1,63}$'),
  external_object_id TEXT NOT NULL CHECK (char_length(trim(external_object_id)) > 0),
  direction TEXT NOT NULL CHECK (direction IN ('credit', 'debit')),
  amount_minor BIGINT NOT NULL CHECK (amount_minor >= 0),
  currency CHAR(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
  status TEXT NOT NULL CHECK (
    status IN ('pending', 'authorized', 'captured', 'settled', 'failed', 'canceled', 'reversed')
  ),
  refunded_amount_minor BIGINT NOT NULL DEFAULT 0 CHECK (refunded_amount_minor >= 0),
  disputed_amount_minor BIGINT NOT NULL DEFAULT 0 CHECK (disputed_amount_minor >= 0),
  last_canonical_event_id UUID NOT NULL,
  first_occurred_at TIMESTAMPTZ NOT NULL,
  last_occurred_at TIMESTAMPTZ NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT transactions_scope_object_unique UNIQUE (tenant_id, environment, source_id, external_object_id),
  CONSTRAINT fk_transactions_source
    FOREIGN KEY (tenant_id, environment, source_id)
    REFERENCES public.sources (tenant_id, environment, id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_transactions_last_event
    FOREIGN KEY (tenant_id, environment, last_canonical_event_id)
    REFERENCES public.canonical_events (tenant_id, environment, id)
    ON DELETE RESTRICT
);

CREATE INDEX idx_transactions_tenant_env_occurred
  ON public.transactions (tenant_id, environment, last_occurred_at DESC, id DESC);
CREATE INDEX idx_transactions_tenant_env_status
  ON public.transactions (tenant_id, environment, status, last_occurred_at DESC, id DESC);
CREATE INDEX idx_transactions_tenant_env_provider
  ON public.transactions (tenant_id, environment, provider, last_occurred_at DESC, id DESC);
CREATE INDEX idx_transactions_tenant_env_currency
  ON public.transactions (tenant_id, environment, currency, last_occurred_at DESC, id DESC);
CREATE INDEX idx_transactions_tenant_env_ext_obj
  ON public.transactions (tenant_id, environment, external_object_id, last_occurred_at DESC, id DESC);

CREATE TRIGGER trg_transactions_no_delete
  BEFORE DELETE OR TRUNCATE ON public.transactions
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.transactions FORCE ROW LEVEL SECURITY;

CREATE POLICY transactions_tenant_isolation ON public.transactions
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

REVOKE ALL ON TABLE public.transactions FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE public.transactions TO bronze_app;

-- +goose Down
DROP TABLE IF EXISTS public.transactions;
DROP TABLE IF EXISTS public.ledger_entries;
DROP TABLE IF EXISTS public.canonical_events;
ALTER TABLE public.raw_events DROP CONSTRAINT IF EXISTS raw_events_tenant_env_key_unique;
