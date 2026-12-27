-- Eclipse Auth PostgreSQL schema (Supabase / Render).
-- Safe to run on an empty database. Does not migrate existing SQLite rows:
-- use database/migrate_sqlite_to_pg.py for data migration after a backup.
CREATE TABLE IF NOT EXISTS profiles (
    id SERIAL PRIMARY KEY,
    username TEXT NOT NULL,
    email TEXT,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    iterations INTEGER NOT NULL,
    game_name TEXT NOT NULL,
    allowed_versions TEXT NOT NULL DEFAULT '1.21.11',
    blocked INTEGER NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL,
    email_verified INTEGER NOT NULL DEFAULT 1,
    verify_code_hash TEXT,
    verify_expires BIGINT,
    verify_attempts INTEGER NOT NULL DEFAULT 0,
    verify_sent_at BIGINT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_profiles_username_lower ON profiles (LOWER(username));
CREATE UNIQUE INDEX IF NOT EXISTS idx_profiles_email_lower ON profiles (LOWER(email)) WHERE email IS NOT NULL;

-- One row per profile guarantees exactly one active session per account.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    profile_id INTEGER NOT NULL UNIQUE REFERENCES profiles(id) ON DELETE CASCADE,
    expires_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_profile_unique ON sessions (profile_id);

-- Upgrade path for a database created by an earlier revision of the server.
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS email_verified INTEGER NOT NULL DEFAULT 1;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS verify_code_hash TEXT;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS verify_expires BIGINT;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS verify_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS verify_sent_at BIGINT;
