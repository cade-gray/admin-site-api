-- Admin flag on auth_db users, for accounts created by Sign in with Google.
-- Every user that exists when this runs keeps the access it has today (all
-- accounts were full admins until now). Accounts made later through Google
-- start as regular users: they can sign in and sync PlateFind, but jokedle-api's
-- joke editing and admin-site-api's POST /joke refuse them.
--
-- Run against auth_db as the owner of users or a superuser (ALTER TABLE needs
-- it), as one script:
--   psql -d auth_db -f db/migrations/003_user_admin_flag.sql
-- Run it before deploying admin-site-api or jokedle-api code that reads
-- is_admin. Safe to run again: existing users are promoted only on the run
-- that adds the column.

BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'is_admin'
  ) THEN
    ALTER TABLE users ADD COLUMN is_admin BOOLEAN NOT NULL DEFAULT false;
    UPDATE users SET is_admin = true;
  END IF;
END
$$;

COMMIT;

-- Check who is an admin afterwards; demote anyone who shouldn't be with
--   UPDATE users SET is_admin = false WHERE username = '...';
SELECT idusers, username, is_admin FROM users ORDER BY idusers;
