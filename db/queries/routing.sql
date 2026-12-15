-- name: CreateRoute :one
INSERT INTO public.routes (
  id,
  tenant_id,
  environment,
  name,
  target_url,
  status,
  payload_format,
  filter,
  headers,
  signing_secret_ciphertext,
  key_version,
  max_attempts,
  timeout_ms,
  backoff_initial_ms,
  backoff_max_ms,
  rate_limit_per_sec,
  rate_limit_burst,
  circuit_breaker_enabled,
  circuit_breaker_failure_threshold,
  circuit_breaker_open_seconds,
  circuit_breaker_half_open_max_requests
)
VALUES (
  $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
  $12, $13, $14, $15, $16, $17, $18, $19, $20, $21
)
RETURNING
  id,
  tenant_id,
  environment,
  name,
  target_url,
  status,
  payload_format,
  filter,
  headers,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  secret_rotated_at,
  max_attempts,
  timeout_ms,
  backoff_initial_ms,
  backoff_max_ms,
  rate_limit_per_sec,
  rate_limit_burst,
  circuit_breaker_enabled,
  circuit_breaker_failure_threshold,
  circuit_breaker_open_seconds,
  circuit_breaker_half_open_max_requests,
  created_at,
  updated_at;

-- name: GetRouteByID :one
SELECT
  id,
  tenant_id,
  environment,
  name,
  target_url,
  status,
  payload_format,
  filter,
  headers,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  secret_rotated_at,
  max_attempts,
  timeout_ms,
  backoff_initial_ms,
  backoff_max_ms,
  rate_limit_per_sec,
  rate_limit_burst,
  circuit_breaker_enabled,
  circuit_breaker_failure_threshold,
  circuit_breaker_open_seconds,
  circuit_breaker_half_open_max_requests,
  created_at,
  updated_at
FROM public.routes
WHERE id = $1
LIMIT 1;

-- name: GetRouteByIDForUpdate :one
SELECT
  id,
  tenant_id,
  environment,
  name,
  target_url,
  status,
  payload_format,
  filter,
  headers,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  secret_rotated_at,
  max_attempts,
  timeout_ms,
  backoff_initial_ms,
  backoff_max_ms,
  rate_limit_per_sec,
  rate_limit_burst,
  circuit_breaker_enabled,
  circuit_breaker_failure_threshold,
  circuit_breaker_open_seconds,
  circuit_breaker_half_open_max_requests,
  created_at,
  updated_at
FROM public.routes
WHERE id = $1
FOR UPDATE;

-- name: UpdateRoute :one
UPDATE public.routes
SET
  name = $2,
  target_url = $3,
  status = $4,
  payload_format = $5,
  filter = $6,
  headers = $7,
  max_attempts = $8,
  timeout_ms = $9,
  backoff_initial_ms = $10,
  backoff_max_ms = $11,
  rate_limit_per_sec = $12,
  rate_limit_burst = $13,
  circuit_breaker_enabled = $14,
  circuit_breaker_failure_threshold = $15,
  circuit_breaker_open_seconds = $16,
  circuit_breaker_half_open_max_requests = $17,
  updated_at = now()
WHERE id = $1
RETURNING
  id,
  tenant_id,
  environment,
  name,
  target_url,
  status,
  payload_format,
  filter,
  headers,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  secret_rotated_at,
  max_attempts,
  timeout_ms,
  backoff_initial_ms,
  backoff_max_ms,
  rate_limit_per_sec,
  rate_limit_burst,
  circuit_breaker_enabled,
  circuit_breaker_failure_threshold,
  circuit_breaker_open_seconds,
  circuit_breaker_half_open_max_requests,
  created_at,
  updated_at;

-- name: DeleteRouteByID :execrows
DELETE FROM public.routes
WHERE id = $1;

-- name: ListActiveRoutes :many
SELECT
  id,
  tenant_id,
  environment,
  name,
  target_url,
  status,
  payload_format,
  filter,
  headers,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  secret_rotated_at,
  max_attempts,
  timeout_ms,
  backoff_initial_ms,
  backoff_max_ms,
  rate_limit_per_sec,
  rate_limit_burst,
  circuit_breaker_enabled,
  circuit_breaker_failure_threshold,
  circuit_breaker_open_seconds,
  circuit_breaker_half_open_max_requests,
  created_at,
  updated_at
FROM public.routes
WHERE tenant_id = $1
  AND environment = $2
  AND status = 'active'
ORDER BY created_at ASC, id ASC;

-- name: InsertDeliveryAttempt :one
INSERT INTO public.delivery_attempts (
  id,
  created_at,
  tenant_id,
  environment,
  route_id,
  canonical_event_id,
  delivery_id,
  idempotency_key,
  attempt_number,
  status,
  http_status,
  latency_ms,
  error_code,
  error_message,
  response_snippet,
  is_replay
)
VALUES (
  $1, $2, $3, $4, $5, $6, $7, $8,
  $9, $10, $11, $12, $13, $14, $15, $16
)
RETURNING id, created_at;

-- name: GetDeliveryAttemptByID :one
SELECT
  id,
  created_at,
  tenant_id,
  environment,
  route_id,
  canonical_event_id,
  delivery_id,
  idempotency_key,
  attempt_number,
  status,
  http_status,
  latency_ms,
  error_code,
  error_message,
  response_snippet,
  is_replay
FROM public.delivery_attempts
WHERE tenant_id = $1
  AND environment = $2
  AND id = $3
ORDER BY created_at DESC
LIMIT 1;

-- name: UpsertDeadLetterEvent :one
INSERT INTO public.dead_letter_events (
  id,
  tenant_id,
  environment,
  route_id,
  canonical_event_id,
  last_attempt_id,
  last_attempt_created_at,
  reason,
  status,
  attempt_count,
  last_http_status,
  last_error
)
VALUES (
  $1, $2, $3, $4, $5, $6, $7, $8, 'open', $9, $10, $11
)
ON CONFLICT (tenant_id, environment, route_id, canonical_event_id) DO UPDATE
SET
  last_attempt_id = EXCLUDED.last_attempt_id,
  last_attempt_created_at = EXCLUDED.last_attempt_created_at,
  reason = EXCLUDED.reason,
  status = 'open',
  attempt_count = EXCLUDED.attempt_count,
  last_http_status = EXCLUDED.last_http_status,
  last_error = EXCLUDED.last_error,
  resolved_at = NULL,
  updated_at = now()
RETURNING
  id,
  tenant_id,
  environment,
  route_id,
  canonical_event_id,
  last_attempt_id,
  last_attempt_created_at,
  reason,
  status,
  attempt_count,
  last_http_status,
  last_error,
  replay_count,
  replayed_at,
  resolved_at,
  created_at,
  updated_at;

-- name: GetDeadLetterEventByID :one
SELECT
  id,
  tenant_id,
  environment,
  route_id,
  canonical_event_id,
  last_attempt_id,
  last_attempt_created_at,
  reason,
  status,
  attempt_count,
  last_http_status,
  last_error,
  replay_count,
  replayed_at,
  resolved_at,
  created_at,
  updated_at
FROM public.dead_letter_events
WHERE id = $1
LIMIT 1;
