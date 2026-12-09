-- name: CreateSource :one
INSERT INTO public.sources (
  id,
  tenant_id,
  environment,
  name,
  provider,
  status,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  replay_window_seconds,
  config
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
RETURNING
  id,
  tenant_id,
  environment,
  name,
  provider,
  status,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  replay_window_seconds,
  config,
  created_at,
  updated_at;

-- name: GetSourceByID :one
SELECT
  id,
  tenant_id,
  environment,
  name,
  provider,
  status,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  replay_window_seconds,
  config,
  created_at,
  updated_at
FROM public.sources
WHERE id = $1;

-- name: ListSources :many
SELECT
  id,
  tenant_id,
  environment,
  name,
  provider,
  status,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  replay_window_seconds,
  config,
  created_at,
  updated_at
FROM public.sources
ORDER BY created_at DESC, id DESC;

-- name: RotateSourceSecrets :one
UPDATE public.sources
SET
  secondary_secret_ciphertext = signing_secret_ciphertext,
  secondary_key_version = key_version,
  signing_secret_ciphertext = $2,
  key_version = $3,
  secret_rotated_at = now(),
  updated_at = now()
WHERE id = $1
RETURNING
  id,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  updated_at;

-- name: ClearSecondarySourceSecret :one
UPDATE public.sources
SET
  secondary_secret_ciphertext = NULL,
  secondary_key_version = NULL,
  updated_at = now()
WHERE id = $1
RETURNING
  id,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  updated_at;
