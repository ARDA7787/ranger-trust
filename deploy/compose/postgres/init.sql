-- Separate application databases. The Trino connectors use a read-only login.
CREATE DATABASE claims OWNER warpy;
CREATE ROLE trino_reader LOGIN PASSWORD 'warpy-dev-read-only';
GRANT CONNECT ON DATABASE claims, warpy TO trino_reader;

\connect claims
CREATE SCHEMA IF NOT EXISTS acme AUTHORIZATION warpy;
CREATE TABLE IF NOT EXISTS acme.warpy_policy_probe (marker TEXT NOT NULL);
INSERT INTO acme.warpy_policy_probe (marker) VALUES ('unmasked Ranger probe');
GRANT USAGE ON SCHEMA acme TO trino_reader;
GRANT SELECT ON acme.warpy_policy_probe TO trino_reader;

\connect warpy
GRANT USAGE ON SCHEMA public TO trino_reader;
