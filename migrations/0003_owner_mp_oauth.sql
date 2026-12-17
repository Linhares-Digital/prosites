CREATE TABLE IF NOT EXISTS owner_mp_oauth_states (state_hash TEXT PRIMARY KEY, expires_at TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX IF NOT EXISTS idx_owner_mp_oauth_expiry ON owner_mp_oauth_states(expires_at);
CREATE TABLE IF NOT EXISTS owner_mp_connection (id TEXT PRIMARY KEY, external_user_id TEXT, access_token_ciphertext TEXT NOT NULL, refresh_token_ciphertext TEXT NOT NULL, token_expires_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'connected', updated_at TEXT NOT NULL);
