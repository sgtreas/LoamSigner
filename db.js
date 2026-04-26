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
if (!hasColumn("sign_requests", "signing_mode")) {
  db.exec(`ALTER TABLE sign_requests ADD COLUMN signing_mode TEXT DEFAULT 'parallel'`);
}
if (!hasColumn("sign_requests", "finalized_at")) {
  db.exec(`ALTER TABLE sign_requests ADD COLUMN finalized_at TEXT`);
}
if (!hasColumn("sign_fields", "recipient_id")) {
  db.exec(`ALTER TABLE sign_fields ADD COLUMN recipient_id INTEGER`);
}
db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_sign_requests_seal_uid ON sign_requests(seal_uid)`);

// Per-recipient table for multi-signer flows. A single-recipient
// request is just a degenerate case of one row here — same code path
// for both, no special-casing.
db.exec(`
  CREATE TABLE IF NOT EXISTS sign_recipients (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id      INTEGER NOT NULL,
    name            TEXT NOT NULL,
    email           TEXT NOT NULL,
    signing_order   INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'pending',  -- pending | signed | declined
    access_token    TEXT NOT NULL UNIQUE,
    signed_at       TEXT,
    signature_image TEXT,
    invited_at      TEXT,
    created_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (request_id) REFERENCES sign_requests(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_sign_recipients_request ON sign_recipients(request_id);
  CREATE INDEX IF NOT EXISTS idx_sign_recipients_token ON sign_recipients(access_token);
`);

// Backfill: any existing sign_requests row that doesn't have a
// matching sign_recipients row gets one synthesized from its
// recipient_name/recipient_email + access_token. Idempotent.
db.exec(`
  INSERT INTO sign_recipients (request_id, name, email, signing_order, status, access_token, signed_at, invited_at)
  SELECT r.id, r.recipient_name, r.recipient_email, 0, r.status,
         r.access_token, r.signed_at, r.created_at
  FROM sign_requests r
  WHERE NOT EXISTS (SELECT 1 FROM sign_recipients sr WHERE sr.request_id = r.id);
`);

// Sequence counter table for monotonic per-day UID numbering.
db.exec(`
  CREATE TABLE IF NOT EXISTS uid_sequence (
    date_doctype TEXT PRIMARY KEY,
    next_seq     INTEGER NOT NULL
  );

  -- Per-firm overrides for the canonical seal.png. Single-row store
  -- keyed by 'seal' for now; could extend to multi-asset (header
  -- logo, footer crest, etc.) later.
  CREATE TABLE IF NOT EXISTS firm_assets (
    key         TEXT PRIMARY KEY,
    mime_type   TEXT NOT NULL,
    blob        BLOB NOT NULL,
    updated_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

// ─── Firm assets API ─────────────────────────────────────────────────

export function getFirmAsset(key) {
  return db.prepare(`SELECT * FROM firm_assets WHERE key = ?`).get(key);
}

export function setFirmAsset(key, blob, mimeType) {
  db.prepare(`
    INSERT INTO firm_assets (key, blob, mime_type, updated_at)
    VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET
      blob = excluded.blob,
      mime_type = excluded.mime_type,
      updated_at = datetime('now')
  `).run(key, blob, mimeType);
}

export function deleteFirmAsset(key) {
  db.prepare(`DELETE FROM firm_assets WHERE key = ?`).run(key);
}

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

// ─── Multi-signer recipients ─────────────────────────────────────────

export function insertRecipient({ requestId, name, email, signingOrder, accessToken }) {
  const info = db.prepare(`
    INSERT INTO sign_recipients (request_id, name, email, signing_order, access_token)
    VALUES (?, ?, ?, ?, ?)
  `).run(requestId, name, email, signingOrder, accessToken);
  return Number(info.lastInsertRowid);
}

export function getRecipientByToken(token) {
  return db.prepare(`SELECT * FROM sign_recipients WHERE access_token = ?`).get(token);
}

export function getRecipientsForRequest(requestId) {
  return db.prepare(`
    SELECT * FROM sign_recipients
    WHERE request_id = ?
    ORDER BY signing_order ASC, id ASC
  `).all(requestId);
}

export function markRecipientInvited(recipientId) {
  db.prepare(`
    UPDATE sign_recipients SET invited_at = datetime('now') WHERE id = ?
  `).run(recipientId);
}

export function markRecipientSigned(recipientId, signatureImageBase64) {
  db.prepare(`
    UPDATE sign_recipients
    SET status = 'signed',
        signed_at = datetime('now'),
        signature_image = ?
    WHERE id = ?
  `).run(signatureImageBase64 || null, recipientId);
}

export function markRecipientDeclined(recipientId) {
  db.prepare(`
    UPDATE sign_recipients SET status = 'declined' WHERE id = ?
  `).run(recipientId);
}

/**
 * Atomic finalization: only the FIRST caller for a given request
 * succeeds. Returns true if this caller is the finalizer; false
 * if another already won the race.
 */
export function tryFinalize(requestId) {
  const result = db.prepare(`
    UPDATE sign_requests
    SET finalized_at = datetime('now')
    WHERE id = ? AND finalized_at IS NULL
  `).run(requestId);
  return result.changes > 0;
}

export function getFieldsForRecipient(requestId, recipientId) {
  // Recipients see fields explicitly assigned to them PLUS any
  // unassigned fields (recipient_id IS NULL — legacy single-signer flow).
  return db.prepare(`
    SELECT * FROM sign_fields
    WHERE request_id = ? AND (recipient_id = ? OR recipient_id IS NULL)
    ORDER BY page_number ASC, y_percent ASC, x_percent ASC
  `).all(requestId, recipientId);
}

/**
 * Update a placed field's recipient_id assignment. Used during
 * create when fields are pre-assigned via recipientIndex.
 */
export function setFieldRecipient(fieldId, recipientId) {
  db.prepare(`UPDATE sign_fields SET recipient_id = ? WHERE id = ?`).run(recipientId, fieldId);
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
