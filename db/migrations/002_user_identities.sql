-- Google accounts linked to auth_db users, for "Sign in with Google" (see
-- lib/google.go and routes/google.go). Run against auth_db as a superuser
-- before deploying the code that uses it:
--   psql -d auth_db -f db/migrations/002_user_identities.sql

CREATE TABLE IF NOT EXISTS user_identities (
  id         SERIAL       PRIMARY KEY,
  user_id    INTEGER      NOT NULL REFERENCES users (idusers) ON DELETE CASCADE,
  provider   VARCHAR(20)  NOT NULL,      -- 'google'
  subject    VARCHAR(255) NOT NULL,      -- the provider's stable account id (Google's "sub"), never the email
  email      VARCHAR(320),               -- shown to the user only; not used to match
  created_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT user_identities_provider_subject UNIQUE (provider, subject),  -- one user per Google account
  CONSTRAINT user_identities_user_provider    UNIQUE (user_id, provider)   -- one Google account per user
);

GRANT SELECT, INSERT, UPDATE, DELETE ON user_identities TO gorm;
GRANT USAGE, SELECT ON SEQUENCE user_identities_id_seq TO gorm;
