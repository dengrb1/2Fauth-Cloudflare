-- Incremental sync support for API clients.
-- updated_at is seconds since the Unix epoch so clients can pass it back as ?since=.

ALTER TABLE totp_entries ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE groups ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;

UPDATE totp_entries SET updated_at = CAST(strftime('%s', created_at) AS INTEGER) WHERE updated_at = 0;
UPDATE groups SET updated_at = CAST(strftime('%s', created_at) AS INTEGER) WHERE updated_at = 0;

CREATE INDEX IF NOT EXISTS idx_totp_entries_user_updated ON totp_entries(user_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_groups_user_updated ON groups(user_id, updated_at);

-- Tombstones for entries removed since a client's last sync. Groups have no
-- tombstone: a group that disappears is reported by its absence, and its
-- entries come back with group_id cleared.
CREATE TABLE IF NOT EXISTS deleted_entries (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL,
  deleted_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deleted_entries_user_deleted ON deleted_entries(user_id, deleted_at);
