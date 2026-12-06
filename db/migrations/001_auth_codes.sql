-- One-time sign-in codes for apps outside .cadegray.dev (see lib/codes.go).
-- Run against auth_db as a superuser before deploying the code that uses it:
--   psql -d auth_db -f db/migrations/001_auth_codes.sql

CREATE TABLE IF NOT EXISTS auth_codes (
  code_hash      VARCHAR(64)  PRIMARY KEY,  -- sha256 hex of the code; the code itself is never stored
  username       VARCHAR(45)  NOT NULL,
  redirect_uri   TEXT         NOT NULL,
  code_challenge VARCHAR(43)  NOT NULL,     -- PKCE S256 challenge
  expires_at     TIMESTAMP    NOT NULL,
  created_at     TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS auth_codes_expires_at ON auth_codes (expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON auth_codes TO gorm;
