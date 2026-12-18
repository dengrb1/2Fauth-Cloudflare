CREATE TABLE passkeys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  rp_id TEXT NOT NULL,
  user_handle TEXT NOT NULL,
  credential_id TEXT NOT NULL UNIQUE,
  public_key BLOB NOT NULL,
  counter INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  last_used_at TEXT
);
CREATE INDEX idx_passkeys_owner ON passkeys(user_id, rp_id);

-- Only registration challenges have a session. Logout cancels pending registration.
CREATE TABLE passkey_challenges (
  id TEXT PRIMARY KEY,
  origin TEXT NOT NULL,
  session_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE,
  challenge TEXT NOT NULL,
  user_handle TEXT,
  expires_at INTEGER NOT NULL
);
CREATE INDEX idx_passkey_expiry ON passkey_challenges(expires_at);
