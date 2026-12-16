-- Local development role bootstrap for PostgreSQL 16+.
-- Mirrors production role separation:
--   * bronze_migrator: schema/table owner running goose and rivermigrate
--   * bronze_app:      runtime application/worker role with NOBYPASSRLS and NOSUPERUSER

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bronze_migrator') THEN
    CREATE ROLE bronze_migrator LOGIN PASSWORD 'bronze_migrator_dev' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bronze_app') THEN
    CREATE ROLE bronze_app LOGIN PASSWORD 'bronze_app_dev' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  EXECUTE format('GRANT CONNECT ON DATABASE %I TO bronze_migrator, bronze_app', current_database());
  EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', current_database());
END
$$;

-- Allow bronze_migrator to manage objects in public and the dedicated river schema.
GRANT USAGE, CREATE ON SCHEMA public TO bronze_migrator;
GRANT USAGE ON SCHEMA public TO bronze_app;

CREATE SCHEMA IF NOT EXISTS river AUTHORIZATION bronze_migrator;
GRANT USAGE ON SCHEMA river TO bronze_app;

-- Ensure River tables, sequences, and functions created by bronze_migrator in the river schema are accessible to bronze_app.
ALTER DEFAULT PRIVILEGES FOR ROLE bronze_migrator IN SCHEMA river
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO bronze_app;
ALTER DEFAULT PRIVILEGES FOR ROLE bronze_migrator IN SCHEMA river
  GRANT USAGE, SELECT ON SEQUENCES TO bronze_app;
ALTER DEFAULT PRIVILEGES FOR ROLE bronze_migrator IN SCHEMA river
  GRANT EXECUTE ON FUNCTIONS TO bronze_app;
