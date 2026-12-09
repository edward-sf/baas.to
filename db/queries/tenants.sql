-- name: CreateTenant :one
INSERT INTO public.tenants (id, name, slug, status)
VALUES ($1, $2, $3, $4)
RETURNING id, name, slug, status, created_at, updated_at;

-- name: GetTenantByID :one
SELECT id, name, slug, status, created_at, updated_at
FROM public.tenants
WHERE id = $1;
