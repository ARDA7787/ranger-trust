-- warpy Postgres: the "warpy" database is created by POSTGRES_DB.
-- The claims reference data lives in its own database so Trino can expose it as the "claims" catalog.
CREATE DATABASE claims OWNER warpy;
