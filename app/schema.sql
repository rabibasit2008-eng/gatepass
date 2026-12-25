CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL UNIQUE,
    password_hash   TEXT    NOT NULL,
    role            TEXT    NOT NULL CHECK (role IN ('manager', 'admin', 'guard')),
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    venue_id        INTEGER REFERENCES venues(id),
    created_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS venues (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL UNIQUE,
    type       TEXT NOT NULL CHECK (type IN ('hostel', 'event')),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS guests (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name        TEXT    NOT NULL,
    cnic_encrypted   BLOB    NOT NULL,
    cnic_blind_index TEXT    NOT NULL UNIQUE,
    cnic_last4       TEXT    NOT NULL CHECK (length(cnic_last4) = 4),
    created_by       INTEGER NOT NULL REFERENCES users(id),
    created_at       TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS passes (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    pass_id       TEXT    NOT NULL UNIQUE,
    token_hash    TEXT    NOT NULL,
    guest_id      INTEGER NOT NULL REFERENCES guests(id),
    venue_id      INTEGER NOT NULL REFERENCES venues(id),
    issued_by     INTEGER NOT NULL REFERENCES users(id),
    purpose       TEXT    NOT NULL,
    resident_name TEXT    NOT NULL,
    valid_from    TEXT    NOT NULL,
    expires_at    TEXT    NOT NULL,
    status        TEXT    NOT NULL DEFAULT 'ISSUED'
                  CHECK (status IN ('ISSUED', 'USED', 'REVOKED')),
    signature     TEXT    NOT NULL,
    used_at       TEXT,
    used_by       INTEGER REFERENCES users(id),
    revoked_at    TEXT,
    revoked_by    INTEGER REFERENCES users(id),
    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    CHECK (expires_at > valid_from),
    CHECK (status != 'USED' OR (used_at IS NOT NULL AND used_by IS NOT NULL)),
    CHECK (status != 'REVOKED' OR (revoked_at IS NOT NULL AND revoked_by IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS entry_scans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    pass_id    TEXT,
    guard_id   INTEGER NOT NULL REFERENCES users(id),
    result     TEXT    NOT NULL CHECK (result IN ('VALID', 'ADMITTED', 'REJECTED')),
    reason     TEXT    NOT NULL,
    scanned_at TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  TEXT    NOT NULL,
    user_id    INTEGER REFERENCES users(id),
    username   TEXT,
    action     TEXT    NOT NULL,
    pass_id    TEXT,
    details    TEXT    NOT NULL DEFAULT '',
    prev_hash  TEXT    NOT NULL,
    entry_hash TEXT    NOT NULL UNIQUE
);

CREATE TRIGGER IF NOT EXISTS audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only: UPDATE not allowed');
END;

CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only: DELETE not allowed');
END;

CREATE TRIGGER IF NOT EXISTS entry_scans_no_update
BEFORE UPDATE ON entry_scans
BEGIN
    SELECT RAISE(ABORT, 'entry_scans is append-only: UPDATE not allowed');
END;

CREATE TRIGGER IF NOT EXISTS entry_scans_no_delete
BEFORE DELETE ON entry_scans
BEGIN
    SELECT RAISE(ABORT, 'entry_scans is append-only: DELETE not allowed');
END;

CREATE TRIGGER IF NOT EXISTS passes_status_machine
BEFORE UPDATE OF status ON passes
WHEN NEW.status != OLD.status AND NOT (
    OLD.status = 'ISSUED' AND NEW.status IN ('USED', 'REVOKED')
)
BEGIN
    SELECT RAISE(ABORT, 'invalid pass status change');
END;

CREATE TRIGGER IF NOT EXISTS passes_immutable_fields
BEFORE UPDATE ON passes
WHEN NEW.pass_id != OLD.pass_id OR NEW.token_hash != OLD.token_hash
  OR NEW.signature != OLD.signature OR NEW.guest_id != OLD.guest_id
  OR NEW.venue_id != OLD.venue_id OR NEW.issued_by != OLD.issued_by
  OR NEW.valid_from != OLD.valid_from OR NEW.expires_at != OLD.expires_at
  OR NEW.purpose != OLD.purpose OR NEW.resident_name != OLD.resident_name
BEGIN
    SELECT RAISE(ABORT, 'issued pass data cannot be changed');
END;