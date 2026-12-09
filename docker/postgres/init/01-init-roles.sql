-- Local development role bootstrap for PostgreSQL 16+.
-- Mirrors production role separation:
--   * baas_migrator: schema/table owner running goose and rivermigrate
--   * baas_app:      runtime application/worker role with NOBYPASSRLS and NOSUPERUSER

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'baas_migrator') THEN
    CREATE ROLE baas_migrator LOGIN PASSWORD 'baas_migrator_dev' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'baas_app') THEN
    CREATE ROLE baas_app LOGIN PASSWORD 'baas_app_dev' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  EXECUTE format('GRANT CONNECT ON DATABASE %I TO baas_migrator, baas_app', current_database());
  EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', current_database());
END
$$;

-- Allow baas_migrator to manage objects in public and the dedicated river schema.
GRANT USAGE, CREATE ON SCHEMA public TO baas_migrator;
GRANT USAGE ON SCHEMA public TO baas_app;

CREATE SCHEMA IF NOT EXISTS river AUTHORIZATION baas_migrator;
GRANT USAGE ON SCHEMA river TO baas_app;

-- Ensure River tables, sequences, and functions created by baas_migrator in the river schema are accessible to baas_app.
ALTER DEFAULT PRIVILEGES FOR ROLE baas_migrator IN SCHEMA river
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO baas_app;
ALTER DEFAULT PRIVILEGES FOR ROLE baas_migrator IN SCHEMA river
  GRANT USAGE, SELECT ON SEQUENCES TO baas_app;
ALTER DEFAULT PRIVILEGES FOR ROLE baas_migrator IN SCHEMA river
  GRANT EXECUTE ON FUNCTIONS TO baas_app;
