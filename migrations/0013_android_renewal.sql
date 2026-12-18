-- Existing sessions retain their original deadline until a valid refresh.
ALTER TABLE api_sessions ADD COLUMN renewed_at TEXT;
