-- name: CreateAPIKey :one
INSERT INTO public.api_keys (
  id,
  tenant_id,
  environment,
  name,
  key_prefix,
  key_salt,
  key_hash,
  scopes,
  expires_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING
  id,
  tenant_id,
  environment,
  name,
  key_prefix,
  scopes,
  expires_at,
  revoked_at,
  last_used_at,
  created_at,
  updated_at;

-- name: GetAPIKeyByID :one
SELECT
  id,
  tenant_id,
  environment,
  name,
  key_prefix,
  scopes,
  expires_at,
  revoked_at,
  last_used_at,
  created_at,
  updated_at
FROM public.api_keys
WHERE id = $1;

-- name: ListAPIKeys :many
SELECT
  id,
  tenant_id,
  environment,
  name,
  key_prefix,
  scopes,
  expires_at,
  revoked_at,
  last_used_at,
  created_at,
  updated_at
FROM public.api_keys
ORDER BY created_at DESC, id DESC;

-- name: RevokeAPIKey :one
UPDATE public.api_keys
SET revoked_at = now(), updated_at = now()
WHERE id = $1 AND revoked_at IS NULL
RETURNING id, revoked_at, updated_at;
