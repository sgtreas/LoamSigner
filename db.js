// LoamSigner — SQLite persistence layer.
//
// Three tables:
//   - sign_requests: one per signature envelope
//   - sign_fields:   one per placed field (signature/initials/date/text)
//   - sign_events:   audit-trail events (created, sent, opened, signed, …)
//
// better-sqlite3 = synchronous + simple. Fine for the scale we're
// targeting (one solo practitioner sending 10s of requests/day).
// Migrate to Postgres if that changes.

import Database from "better-sqlite3";

const DB_PATH = process.env.DATABASE_PATH || "./loam-signer.db";

export const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS sign_requests (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    access_token    TEXT NOT NULL UNIQUE,
    public_code     TEXT NOT NULL UNIQUE,
    document_name   TEXT NOT NULL,
    document_blob   BLOB NOT NULL,
    signed_blob     BLOB,
    subject         TEXT,
    custom_message  TEXT,
    recipient_name  TEXT NOT NULL,
    recipient_email TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    expires_at      TEXT,
    created_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    signed_at       TEXT
  );

  CREATE TABLE IF NOT EXISTS sign_fields (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id      INTEGER NOT NULL,
    type            TEXT NOT NULL,
    page_number     INTEGER NOT NULL,
    x_percent       REAL NOT NULL,
    y_percent       REAL NOT NULL,
    width_percent   REAL NOT NULL,
    height_percent  REAL NOT NULL,
    label           TEXT,
    required        INTEGER NOT NULL DEFAULT 1,
    value           TEXT,
    FOREIGN KEY (request_id) REFERENCES sign_requests(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS sign_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id      INTEGER NOT NULL,
    event_type      TEXT NOT NULL,
    occurred_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ip_address      TEXT,
    user_agent      TEXT,
    metadata        TEXT,
    FOREIGN KEY (request_id) REFERENCES sign_requests(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_sign_requests_token ON sign_requests(access_token);
  CREATE INDEX IF NOT EXISTS idx_sign_fields_request ON sign_fields(request_id);
  CREATE INDEX IF NOT EXISTS idx_sign_events_request ON sign_events(request_id);
`);

// ─── Migrations ──────────────────────────────────────────────────────
//
// Add seal/audit columns if they don't exist yet. better-sqlite3's
// CREATE TABLE IF NOT EXISTS won't add new columns to existing tables.
// We probe with PRAGMA + ALTER TABLE ADD COLUMN when needed.

function hasColumn(table, col) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all();
  return cols.some(c => c.name === col);
}

if (!hasColumn("sign_requests", "seal_uid")) {
  db.exec(`ALTER TABLE sign_requests ADD COLUMN seal_uid TEXT`);
}
if (!hasColumn("sign_requests", "document_hash")) {
  db.exec(`ALTER TABLE sign_requests ADD COLUMN document_hash TEXT`);
}
if (!hasColumn("sign_requests", "seal_params")) {
  db.exec(`ALTER TABLE sign_requests ADD COLUMN seal_params TEXT`);
}
if (!hasColumn("sign_requests", "document_type")) {
  db.exec(`ALTER TABLE sign_requests ADD COLUMN document_type TEXT`);
}
db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_sign_requests_seal_uid ON sign_requests(seal_uid)`);

// Sequence counter table for monotonic per-day UID numbering.
db.exec(`
  CREATE TABLE IF NOT EXISTS uid_sequence (
    date_doctype TEXT PRIMARY KEY,
    next_seq     INTEGER NOT NULL
  );
`);

// ─── Queries ─────────────────────────────────────────────────────────

export function insertRequest({
  accessToken, publicCode, documentName, documentBlob,
  subject, customMessage, recipientName, recipientEmail, expiresAt,
  sealUid = null, documentHash = null, sealParams = null, documentType = null,
}) {
  const stmt = db.prepare(`
    INSERT INTO sign_requests (
      access_token, public_code, document_name, document_blob,
      subject, custom_message, recipient_name, recipient_email,
      expires_at, seal_uid, document_hash, seal_params, document_type
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const info = stmt.run(
    accessToken, publicCode, documentName, documentBlob,
    subject || null, customMessage || null, recipientName, recipientEmail,
    expiresAt || null,
    sealUid, documentHash,
    sealParams ? JSON.stringify(sealParams) : null,
    documentType,
  );
  return Number(info.lastInsertRowid);
}

/**
 * Get the next monotonic sequence number for (date, doctype). Used by
 * UID generation so every request gets a unique 5-digit suffix that
 * grows monotonically per (day, type). Resets implicitly when the
 * date+type pair changes.
 */
export function nextSequence(dateYYYYMMDD, docType) {
  const key = `${dateYYYYMMDD}-${docType}`;
  const txn = db.transaction(() => {
    const row = db.prepare(`SELECT next_seq FROM uid_sequence WHERE date_doctype = ?`).get(key);
    const seq = row ? row.next_seq : 1;
    db.prepare(`
      INSERT INTO uid_sequence (date_doctype, next_seq) VALUES (?, ?)
      ON CONFLICT(date_doctype) DO UPDATE SET next_seq = excluded.next_seq
    `).run(key, seq + 1);
    return seq;
  });
  return txn();
}

export function getRequestBySealUid(uid) {
  return db.prepare(`SELECT * FROM sign_requests WHERE seal_uid = ?`).get(uid);
}

export function insertField({
  requestId, type, pageNumber, xPercent, yPercent,
  widthPercent, heightPercent, label, required = true,
}) {
  const stmt = db.prepare(`
    INSERT INTO sign_fields (
      request_id, type, page_number,
      x_percent, y_percent, width_percent, height_percent,
      label, required
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const info = stmt.run(
    requestId, type, pageNumber,
    xPercent, yPercent, widthPercent, heightPercent,
    label || null, required ? 1 : 0,
  );
  return Number(info.lastInsertRowid);
}

export function logEvent({ requestId, eventType, ipAddress, userAgent, metadata }) {
  db.prepare(`
    INSERT INTO sign_events (request_id, event_type, ip_address, user_agent, metadata)
    VALUES (?, ?, ?, ?, ?)
  `).run(
    requestId, eventType,
    ipAddress || null, userAgent || null,
    metadata ? JSON.stringify(metadata) : null,
  );
}

export function getRequestById(id) {
  return db.prepare(`SELECT * FROM sign_requests WHERE id = ?`).get(id);
}

export function getRequestByToken(token) {
  return db.prepare(`SELECT * FROM sign_requests WHERE access_token = ?`).get(token);
}

export function listRequests({ limit = 100, offset = 0 } = {}) {
  return db.prepare(`
    SELECT id, access_token, public_code, document_name, subject,
           recipient_name, recipient_email, status, expires_at,
           created_at, signed_at
    FROM sign_requests
    ORDER BY created_at DESC
    LIMIT ? OFFSET ?
  `).all(limit, offset);
}

export function getFieldsForRequest(requestId) {
  return db.prepare(`
    SELECT * FROM sign_fields
    WHERE request_id = ?
    ORDER BY page_number ASC, y_percent ASC, x_percent ASC
  `).all(requestId);
}

export function setFieldValue(fieldId, value) {
  db.prepare(`UPDATE sign_fields SET value = ? WHERE id = ?`).run(value, fieldId);
}

export function markSigned(requestId, signedBlob) {
  db.prepare(`
    UPDATE sign_requests
    SET status = 'signed',
        signed_blob = ?,
        signed_at = datetime('now')
    WHERE id = ?
  `).run(signedBlob, requestId);
}

export function markDeclined(requestId) {
  db.prepare(`UPDATE sign_requests SET status = 'declined' WHERE id = ?`).run(requestId);
}

export function markVoided(requestId) {
  db.prepare(`UPDATE sign_requests SET status = 'voided' WHERE id = ?`).run(requestId);
}

export function getEvents(requestId) {
  return db.prepare(`
    SELECT * FROM sign_events
    WHERE request_id = ?
    ORDER BY occurred_at ASC
  `).all(requestId);
}
