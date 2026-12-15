-- name: InsertCanonicalEvent :one
INSERT INTO public.canonical_events (
  id,
  tenant_id,
  environment,
  source_id,
  raw_event_id,
  raw_event_created_at,
  provider,
  provider_event_type,
  external_event_id,
  event_type,
  external_object_id,
  occurred_at,
  data,
  metadata
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
ON CONFLICT (tenant_id, raw_event_id) DO NOTHING
RETURNING id, created_at;

-- name: GetCanonicalEventByID :one
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  raw_event_id,
  raw_event_created_at,
  provider,
  provider_event_type,
  external_event_id,
  event_type,
  external_object_id,
  occurred_at,
  data,
  metadata,
  created_at
FROM public.canonical_events
WHERE id = $1
LIMIT 1;

-- name: ListCanonicalEvents :many
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  raw_event_id,
  raw_event_created_at,
  provider,
  provider_event_type,
  external_event_id,
  event_type,
  external_object_id,
  occurred_at,
  data,
  metadata,
  created_at
FROM public.canonical_events
WHERE (sqlc.narg('provider')::text IS NULL OR provider = sqlc.narg('provider')::text)
  AND (sqlc.narg('event_type')::text IS NULL OR event_type = sqlc.narg('event_type')::text)
  AND (sqlc.narg('external_object_id')::text IS NULL OR external_object_id = sqlc.narg('external_object_id')::text)
  AND (sqlc.narg('from_time')::timestamptz IS NULL OR occurred_at >= sqlc.narg('from_time')::timestamptz)
  AND (sqlc.narg('to_time')::timestamptz IS NULL OR occurred_at <= sqlc.narg('to_time')::timestamptz)
  AND (
    sqlc.narg('cursor_time')::timestamptz IS NULL
    OR (occurred_at, id) < (sqlc.narg('cursor_time')::timestamptz, sqlc.narg('cursor_id')::uuid)
  )
ORDER BY occurred_at DESC, id DESC
LIMIT sqlc.arg('page_limit')::int;

-- name: InsertLedgerEntry :one
INSERT INTO public.ledger_entries (
  id,
  tenant_id,
  environment,
  source_id,
  canonical_event_id,
  external_object_id,
  entry_type,
  direction,
  amount_minor,
  currency,
  status,
  occurred_at,
  metadata
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
RETURNING id, created_at;

-- name: ListLedgerEntriesByTransaction :many
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  canonical_event_id,
  external_object_id,
  entry_type,
  direction,
  amount_minor,
  currency,
  status,
  occurred_at,
  metadata,
  created_at
FROM public.ledger_entries
WHERE source_id = sqlc.arg('source_id')::uuid
  AND external_object_id = sqlc.arg('external_object_id')::text
  AND (
    sqlc.narg('cursor_time')::timestamptz IS NULL
    OR (occurred_at, id) < (sqlc.narg('cursor_time')::timestamptz, sqlc.narg('cursor_id')::uuid)
  )
ORDER BY occurred_at DESC, id DESC
LIMIT sqlc.arg('page_limit')::int;

-- name: InsertTransactionIfNotExists :one
INSERT INTO public.transactions (
  id,
  tenant_id,
  environment,
  source_id,
  provider,
  external_object_id,
  direction,
  amount_minor,
  currency,
  status,
  refunded_amount_minor,
  disputed_amount_minor,
  last_canonical_event_id,
  first_occurred_at,
  last_occurred_at,
  metadata
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
ON CONFLICT (tenant_id, environment, source_id, external_object_id) DO NOTHING
RETURNING id;

-- name: GetTransactionForUpdate :one
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  provider,
  external_object_id,
  direction,
  amount_minor,
  currency,
  status,
  refunded_amount_minor,
  disputed_amount_minor,
  last_canonical_event_id,
  first_occurred_at,
  last_occurred_at,
  metadata,
  created_at,
  updated_at
FROM public.transactions
WHERE tenant_id = $1
  AND environment = $2
  AND source_id = $3
  AND external_object_id = $4
FOR UPDATE;

-- name: UpdateTransactionProjection :one
UPDATE public.transactions
SET
  direction = $2,
  amount_minor = $3,
  status = $4,
  refunded_amount_minor = $5,
  disputed_amount_minor = $6,
  last_canonical_event_id = $7,
  first_occurred_at = $8,
  last_occurred_at = $9,
  metadata = $10,
  updated_at = now()
WHERE id = $1
RETURNING id, updated_at;

-- name: GetTransactionByID :one
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  provider,
  external_object_id,
  direction,
  amount_minor,
  currency,
  status,
  refunded_amount_minor,
  disputed_amount_minor,
  last_canonical_event_id,
  first_occurred_at,
  last_occurred_at,
  metadata,
  created_at,
  updated_at
FROM public.transactions
WHERE id = $1
LIMIT 1;

-- name: ListTransactions :many
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  provider,
  external_object_id,
  direction,
  amount_minor,
  currency,
  status,
  refunded_amount_minor,
  disputed_amount_minor,
  last_canonical_event_id,
  first_occurred_at,
  last_occurred_at,
  metadata,
  created_at,
  updated_at
FROM public.transactions
WHERE (sqlc.narg('provider')::text IS NULL OR provider = sqlc.narg('provider')::text)
  AND (sqlc.narg('status')::text IS NULL OR status = sqlc.narg('status')::text)
  AND (sqlc.narg('currency')::char(3) IS NULL OR currency = sqlc.narg('currency')::char(3))
  AND (sqlc.narg('external_object_id')::text IS NULL OR external_object_id = sqlc.narg('external_object_id')::text)
  AND (sqlc.narg('from_time')::timestamptz IS NULL OR last_occurred_at >= sqlc.narg('from_time')::timestamptz)
  AND (sqlc.narg('to_time')::timestamptz IS NULL OR last_occurred_at <= sqlc.narg('to_time')::timestamptz)
  AND (
    sqlc.narg('cursor_time')::timestamptz IS NULL
    OR (last_occurred_at, id) < (sqlc.narg('cursor_time')::timestamptz, sqlc.narg('cursor_id')::uuid)
  )
ORDER BY last_occurred_at DESC, id DESC
LIMIT sqlc.arg('page_limit')::int;
