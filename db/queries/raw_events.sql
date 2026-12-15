-- name: InsertRawEventDedup :one
INSERT INTO public.raw_event_dedup (
  tenant_id,
  environment,
  source_id,
  external_event_id,
  raw_event_id
)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (tenant_id, source_id, external_event_id) DO NOTHING
RETURNING raw_event_id, received_at;

-- name: GetRawEventDedup :one
SELECT
  tenant_id,
  environment,
  source_id,
  external_event_id,
  raw_event_id,
  received_at
FROM public.raw_event_dedup
WHERE tenant_id = $1 AND source_id = $2 AND external_event_id = $3;

-- name: InsertRawEvent :one
INSERT INTO public.raw_events (
  id,
  created_at,
  tenant_id,
  environment,
  source_id,
  external_event_id,
  provider,
  provider_event_type,
  headers,
  payload,
  payload_sha256,
  content_type,
  request_id
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
RETURNING
  id,
  created_at,
  tenant_id,
  environment,
  source_id,
  external_event_id,
  provider,
  provider_event_type,
  content_type,
  request_id;

-- name: GetRawEventByID :one
SELECT
  id,
  created_at,
  tenant_id,
  environment,
  source_id,
  external_event_id,
  provider,
  provider_event_type,
  headers,
  payload,
  payload_sha256,
  content_type,
  request_id
FROM public.raw_events
WHERE id = $1
LIMIT 1;

-- name: GetRawEventByKey :one
SELECT
  id,
  created_at,
  tenant_id,
  environment,
  source_id,
  external_event_id,
  provider,
  provider_event_type,
  headers,
  payload,
  payload_sha256,
  content_type,
  request_id
FROM public.raw_events
WHERE created_at = $1 AND id = $2
LIMIT 1;

-- name: ListRawEvents :many
SELECT
  id,
  created_at,
  tenant_id,
  environment,
  source_id,
  external_event_id,
  provider,
  provider_event_type,
  content_type,
  request_id
FROM public.raw_events
ORDER BY created_at DESC, id DESC
LIMIT $1;
