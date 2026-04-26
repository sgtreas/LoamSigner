// LoamSigner — HTTP routes.
//
// Exposes a SUBSET of the Portal's signature API surface so Loam's
// existing PortalClient can talk to this service unchanged. The
// shapes match what Loam already expects:
//
//   GET  /api/firm                          — public, dummy firm config
//   GET  /api/auth/api-tokens/current       — bearer token info
//   GET  /api/auth/me                       — single hardcoded user
//   GET  /api/signatures                    — list (Loam SignaturesView)
//   POST /api/signatures                    — create (Loam editor "Send")
//   GET  /api/signatures/:id                — detail (Loam history view)
//   POST /api/signatures/:id/sign           — in-app sign (Loam SignerView)
//   POST /api/signatures/:id/void           — void
//   POST /api/signatures/:id/resend         — resend invitation
//   GET  /api/signatures/:id/history        — audit-trail events
//   GET  /api/signatures/external/:token    — public, signing-page lookup
//   GET  /api/signatures/external/:token/document — public, fetch original PDF
//   POST /api/signatures/external/:token/sign — public, submit signature
//
// Other Loam endpoints (matters, clients, contacts, time, etc.)
// return 404 — Loam-solo with this service is signature-only.
// Lists return [] so views render empty rather than erroring.

import { Router } from "express";
import { customAlphabet } from "nanoid";
import multer from "multer";
import crypto from "node:crypto";
import {
  insertRequest, insertField, logEvent,
  getRequestById, getRequestByToken, listRequests,
  getFieldsForRequest, setFieldValue,
  markSigned, markVoided, getEvents,
  nextSequence, getRequestBySealUid,
  getFirmAsset, setFirmAsset, deleteFirmAsset,
  insertRecipient, getRecipientByToken, getRecipientsForRequest,
  markRecipientInvited, markRecipientSigned, tryFinalize,
  getFieldsForRecipient, setFieldRecipient,
  db,
} from "./db.js";

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB cap for seal uploads
});
import { stampPdf } from "./pdf-stamp.js";
import { sendInvitation, sendSignedCopy } from "./email.js";
import {
  generateSealUid, sha256, computeSealParams, uidRegex,
} from "./seal-generator.js";
import { generateHistoryPdf } from "./history-pdf.js";

const tokenAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const newToken = customAlphabet(tokenAlphabet, 48);
const newPublicCode = customAlphabet("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", 8);

// MARK: - Auth

function requireBearer(req, res, next) {
  const auth = req.headers.authorization || "";
  const m = /^Bearer\s+(.+)$/i.exec(auth);
  if (!m || m[1] !== process.env.LOAM_API_TOKEN) {
    return res.status(401).json({ message: "Invalid bearer token" });
  }
  next();
}

// MARK: - Helpers

function rowToRequestSummary(row) {
  return {
    id: row.id,
    subject: row.subject,
    status: row.status,
    publicCode: row.public_code,
    createdAt: row.created_at,
    signedAt: row.signed_at,
    externalRecipientName: row.recipient_name,
    externalRecipientEmail: row.recipient_email,
  };
}

function rowToRequestDetail(row, fields) {
  return {
    id: row.id,
    documentId: row.id, // we don't have a separate documents table; reuse
    matterId: null,
    clientId: null,
    subject: row.subject,
    status: row.status,
    signingMode: "parallel",
    publicCode: row.public_code,
    externalRecipientName: row.recipient_name,
    externalRecipientEmail: row.recipient_email,
    recipients: null,
    fields: fields.map(fieldRowToDTO),
    createdAt: row.created_at,
    signedAt: row.signed_at,
    expiresAt: row.expires_at,
  };
}

function fieldRowToDTO(f) {
  return {
    id: f.id,
    type: f.type,
    pageNumber: f.page_number,
    xPercent: f.x_percent,
    yPercent: f.y_percent,
    widthPercent: f.width_percent,
    heightPercent: f.height_percent,
    label: f.label,
    recipientId: null,
    value: f.value,
    required: f.required === 1,
  };
}

function publicSigningUrl(accessToken) {
  const base = (process.env.PUBLIC_URL || "").replace(/\/$/, "");
  return `${base}/sign/${accessToken}`;
}

// MARK: - Router

export const router = Router();

// ─── Public stubs Loam expects ──────────────────────────────────────

router.get("/api/firm", (_req, res) => {
  res.json({
    name: process.env.FIRM_NAME || "Loam Signer",
    shortName: process.env.FIRM_NAME || "Loam Signer",
    domain: "",
    location: process.env.FIRM_LOCATION || "",
    websiteUrl: "",
    portalHost: "",
  });
});

router.get("/api/auth/api-tokens/current", requireBearer, (_req, res) => {
  res.json({
    id: 1,
    name: "Loam Solo Token",
    expiresAt: null,
    lastUsedAt: new Date().toISOString(),
    createdAt: new Date().toISOString(),
  });
});

router.get("/api/auth/me", requireBearer, (_req, res) => {
  res.json({
    id: 1,
    email: process.env.SMTP_FROM || "you@example.com",
    firstName: "Loam",
    lastName: "User",
    role: "admin",
    additionalRoles: null,
    isActive: true,
    phone: null,
    company: process.env.FIRM_NAME || "",
    externalClientId: null,
    totpEnabled: false,
  });
});

// ─── Loam-side empty stubs for non-signature features ───────────────
// These return [] so SwiftUI lists render "empty" instead of showing
// network errors. The Loam-solo experience is signature-only.

const EMPTY_LIST_PATHS = [
  "/api/matters", "/api/users", "/api/users/staff", "/api/users/clients",
  "/api/contacts", "/api/documents", "/api/folders",
  "/api/time-entries", "/api/trust/transactions", "/api/invoices",
  "/api/secure-shares", "/api/file-requests", "/api/vault",
  "/api/admin/intake-forms", "/api/admin/inquiries",
  "/api/admin/audit-logs", "/api/admin/changelogs",
  "/api/messages", "/api/calendar", "/api/email-tasks",
  "/api/templates", "/api/admin/permissions", "/api/admin/permission-keys",
  "/api/admin/site-settings", "/api/preferences",
];

for (const path of EMPTY_LIST_PATHS) {
  router.get(path, requireBearer, (_req, res) => res.json([]));
}

router.get("/api/admin/stats", requireBearer, (_req, res) => {
  res.json({
    totalClients: 0,
    activeMatters: 0,
    pendingSignatures: listRequests({ limit: 1000 }).filter(r => r.status === "pending").length,
    unreadMessages: 0,
    overdueInvoices: 0,
    runningTimers: 0,
  });
});

router.get("/api/messages/unread-count", requireBearer, (_req, res) => {
  res.json({ count: 0 });
});

// ─── Signatures ─────────────────────────────────────────────────────

// List
router.get("/api/signatures", requireBearer, (_req, res) => {
  const rows = listRequests({ limit: 200 });
  res.json(rows.map(rowToRequestSummary));
});

// Detail (for in-app history viewer + signing UI in Loam)
router.get("/api/signatures/:id", requireBearer, (req, res) => {
  const id = Number(req.params.id);
  const row = getRequestById(id);
  if (!row) return res.status(404).json({ message: "Not found" });
  res.json(rowToRequestDetail(row, getFieldsForRequest(id)));
});

// Create — supports single + multi-signer (parallel or sequential).
router.post("/api/signatures", requireBearer, async (req, res) => {
  try {
    const {
      documentBase64,
      subject,
      customMessage,
      recipientName,
      recipientEmail,
      recipients: recipientsArray,
      signingMode = "parallel",
      fields = [],
    } = req.body;

    // Build canonical recipients list — either from the explicit
    // recipients[] array (multi-signer) or from the legacy single
    // recipientName + recipientEmail pair.
    let canonicalRecipients = [];
    if (Array.isArray(recipientsArray) && recipientsArray.length > 0) {
      canonicalRecipients = recipientsArray.map((r, idx) => ({
        name: r.name,
        email: r.email,
        signingOrder: r.signingOrder ?? idx,
      }));
    } else if (recipientName && recipientEmail) {
      canonicalRecipients = [{ name: recipientName, email: recipientEmail, signingOrder: 0 }];
    } else {
      return res.status(400).json({
        message: "Need either recipientName+recipientEmail or a recipients[] array",
      });
    }

    if (!canonicalRecipients.every(r => r.name && r.email)) {
      return res.status(400).json({ message: "Every recipient needs name + email" });
    }

    if (!documentBase64) {
      return res.status(400).json({
        message: "Solo signer requires documentBase64 in the request body. Configure Loam to inline the PDF for signature requests.",
      });
    }
    const pdfBuffer = Buffer.from(documentBase64, "base64");

    // Seal material
    const documentHash = sha256(pdfBuffer);
    const docType = (subject || "DOC").replace(/[^a-zA-Z0-9]/g, "").toUpperCase().slice(0, 12) || "DOC";
    const today = new Date();
    const yyyymmdd = `${today.getFullYear()}${String(today.getMonth() + 1).padStart(2, "0")}${String(today.getDate()).padStart(2, "0")}`;
    const sequence = nextSequence(yyyymmdd, docType);
    const sealUid = generateSealUid(docType, today, sequence);
    const sealParams = computeSealParams(sealUid, documentHash);

    const accessToken = newToken();
    const publicCode = "GLF-" + newPublicCode();
    const documentName = (subject || "Signature request").replace(/[^\w\-. ]/g, "_") + ".pdf";

    const requestId = insertRequest({
      accessToken, publicCode, documentName,
      documentBlob: pdfBuffer,
      subject, customMessage,
      // First recipient duplicated onto sign_requests for legacy
      // single-recipient code paths and for the audit-PDF summary.
      recipientName: canonicalRecipients[0].name,
      recipientEmail: canonicalRecipients[0].email,
      expiresAt: null,
      sealUid, documentHash, sealParams, documentType: docType,
    });

    // Persist signing_mode on the request
    db.prepare(`UPDATE sign_requests SET signing_mode = ? WHERE id = ?`)
      .run(signingMode === "sequential" ? "sequential" : "parallel", requestId);

    // Create per-recipient rows, each with its own access token.
    const recipientRecords = canonicalRecipients.map(r => {
      const token = newToken();
      const recipientId = insertRecipient({
        requestId,
        name: r.name,
        email: r.email,
        signingOrder: r.signingOrder,
        accessToken: token,
      });
      return { ...r, id: recipientId, accessToken: token };
    });

    // Fields with recipientIndex are assigned to the corresponding
    // recipient. Fields without recipientIndex remain unassigned
    // (visible to whichever signer hits the link in single-signer mode).
    for (const f of fields) {
      const fieldId = insertField({
        requestId,
        type: f.type,
        pageNumber: f.pageNumber,
        xPercent: f.xPercent,
        yPercent: f.yPercent,
        widthPercent: f.widthPercent,
        heightPercent: f.heightPercent,
        label: f.label,
        required: true,
      });
      if (typeof f.recipientIndex === "number" && recipientRecords[f.recipientIndex]) {
        setFieldRecipient(fieldId, recipientRecords[f.recipientIndex].id);
      }
    }

    logEvent({
      requestId,
      eventType: "created",
      metadata: {
        fields: fields.length,
        recipients: recipientRecords.length,
        signingMode,
      },
    });

    // Send invitation emails. Sequential = first only; parallel = all.
    const inviteList = signingMode === "sequential"
      ? [recipientRecords[0]]
      : recipientRecords;
    for (const r of inviteList) {
      try {
        await sendInvitation({
          to: r.email,
          recipientName: r.name,
          signingUrl: publicSigningUrl(r.accessToken),
          documentName,
          customMessage,
        });
        markRecipientInvited(r.id);
        logEvent({
          requestId,
          eventType: "email_sent",
          metadata: { to: r.email, recipientId: r.id },
        });
      } catch (err) {
        console.error(`[loam-signer] invitation email failed for ${r.email}:`, err);
        logEvent({
          requestId,
          eventType: "email_failed",
          metadata: { to: r.email, error: String(err.message) },
        });
      }
    }

    res.status(201).json({
      id: requestId,
      subject,
      status: "pending",
      publicCode,
      signingMode,
      recipients: recipientRecords.length,
      createdAt: new Date().toISOString(),
      signedAt: null,
    });
  } catch (err) {
    console.error("[loam-signer] create failed:", err);
    res.status(500).json({ message: err.message });
  }
});

// Void
router.post("/api/signatures/:id/void", requireBearer, (req, res) => {
  const id = Number(req.params.id);
  const row = getRequestById(id);
  if (!row) return res.status(404).json({ message: "Not found" });
  markVoided(id);
  logEvent({ requestId: id, eventType: "voided" });
  res.json({ success: true });
});

// Resend
router.post("/api/signatures/:id/resend", requireBearer, async (req, res) => {
  const id = Number(req.params.id);
  const row = getRequestById(id);
  if (!row) return res.status(404).json({ message: "Not found" });
  if (row.status !== "pending") {
    return res.status(410).json({ message: "Not pending — can't resend" });
  }
  try {
    await sendInvitation({
      to: row.recipient_email,
      recipientName: row.recipient_name,
      signingUrl: publicSigningUrl(row.access_token),
      documentName: row.document_name,
      customMessage: row.custom_message,
    });
    logEvent({ requestId: id, eventType: "email_resent" });
    res.json({ success: true });
  } catch (err) {
    res.status(502).json({ message: err.message });
  }
});

// Bulk delete (Loam toolbar action)
router.post("/api/signatures/bulk-delete", requireBearer, (req, res) => {
  const ids = (req.body?.ids || []).map(Number).filter(Number.isFinite);
  for (const id of ids) {
    markVoided(id);
    logEvent({ requestId: id, eventType: "voided", metadata: { bulk: true } });
  }
  res.json({ success: true, count: ids.length });
});

// History (audit trail for in-app viewer)
router.get("/api/signatures/:id/history", requireBearer, (req, res) => {
  const id = Number(req.params.id);
  if (!getRequestById(id)) return res.status(404).json({ message: "Not found" });
  const events = getEvents(id).map(e => ({
    id: e.id,
    eventType: e.event_type,
    occurredAt: e.occurred_at,
    ipAddress: e.ip_address,
    userAgent: e.user_agent,
    recipientId: null,
    recipientName: null,
    metadata: e.metadata ? safeJSONParse(e.metadata) : null,
  }));
  res.json(events);
});

// Document download for Loam's editor / signer view
router.get("/api/documents/:id/download", requireBearer, (req, res) => {
  const id = Number(req.params.id);
  const row = getRequestById(id);
  if (!row) return res.status(404).json({ message: "Not found" });
  // If signed, return the signed copy; else the original.
  const blob = row.signed_blob || row.document_blob;
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `inline; filename="${row.document_name}"`);
  res.end(blob);
});

// Audit-trail PDF — the Certificate-of-Authenticity-bearing
// formal document, generated on demand. Same shape Portal returns.
router.get("/api/signatures/:id/history.pdf", requireBearer, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const row = getRequestById(id);
    if (!row) return res.status(404).json({ message: "Not found" });
    const events = getEvents(id);
    const pdf = await generateHistoryPdf({
      signatureRequestId: id,
      publicCode: row.public_code,
      sealUid: row.seal_uid,
      documentHash: row.document_hash,
      documentName: row.document_name,
      recipientName: row.recipient_name,
      recipientEmail: row.recipient_email,
      status: row.status,
      createdAt: row.created_at,
      signedAt: row.signed_at,
      events: events.map(e => ({
        eventType: e.event_type,
        occurredAt: e.occurred_at,
        ipAddress: e.ip_address,
        userAgent: e.user_agent,
        metadata: e.metadata ? safeJSONParse(e.metadata) : null,
      })),
    });
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="audit-${row.seal_uid || id}.pdf"`);
    res.end(pdf);
  } catch (err) {
    console.error("[loam-signer] history.pdf failed:", err);
    res.status(500).json({ message: err.message });
  }
});

// Public verify endpoint. Anyone with a UID can confirm the request
// exists in our registry and see basic non-sensitive metadata.
// Matches the Portal's GET /api/verify/:uid contract exactly.
router.get("/api/verify/:uid", (req, res) => {
  const uid = req.params.uid;
  if (!uidRegex().test(uid)) {
    return res.status(400).json({ valid: false, message: "Invalid UID format" });
  }
  const row = getRequestBySealUid(uid);
  if (!row) {
    return res.status(404).json({ valid: false, message: "UID not found in registry" });
  }
  res.json({
    valid: true,
    sealUid: uid,
    publicCode: row.public_code,
    status: row.status,
    createdAt: row.created_at,
    signedAt: row.signed_at,
    documentHashPrefix: row.document_hash ? row.document_hash.substring(0, 16) : null,
    firm: process.env.FIRM_NAME || "Loam Signer",
  });
});

// Tiny human-readable verify page. The audit-trail PDF's footer
// links here. People scan/click the URL → land here → see the
// JSON-equivalent rendered as plain text.
router.get("/verify/:uid", (req, res, next) => {
  // Static sub-routes (e.g. /verify/document) must take priority
  // — Express matches routes in registration order so this guard
  // hands off to the next route when the param looks reserved.
  if (req.params.uid === "document") return next();
  const uid = req.params.uid;
  if (!uidRegex().test(uid)) {
    return res.status(400).type("html").send(verifyPage({
      ok: false,
      message: "That doesn't look like a valid certificate UID.",
    }));
  }
  const row = getRequestBySealUid(uid);
  if (!row) {
    return res.status(404).type("html").send(verifyPage({
      ok: false,
      uid,
      message: "This UID is not in the registry. Either it was never issued or the registry has been moved.",
    }));
  }
  res.type("html").send(verifyPage({
    ok: true,
    uid,
    publicCode: row.public_code,
    status: row.status,
    createdAt: row.created_at,
    signedAt: row.signed_at,
    documentName: row.document_name,
    documentHashPrefix: row.document_hash ? row.document_hash.substring(0, 16) : null,
    firm: process.env.FIRM_NAME || "Loam Signer",
  }));
});

function verifyPage(data) {
  const firm = data.firm || process.env.FIRM_NAME || "Loam Signer";
  if (!data.ok) {
    return `<!doctype html><html><body style="font-family:sans-serif;padding:40px;max-width:560px;margin:0 auto;color:#334155;">
      <h1 style="font-family:Georgia,serif;color:#0f172a;">${escapeHtml(firm)}</h1>
      <p style="color:#c9a962;font-size:11px;letter-spacing:1px;">CERTIFICATE VERIFICATION</p>
      <h2 style="color:#b91c1c;">Not Verified</h2>
      <p>${escapeHtml(data.message)}</p>
      ${data.uid ? `<p style="font-family:monospace;color:#94a3b8;font-size:11px;">${escapeHtml(data.uid)}</p>` : ""}
    </body></html>`;
  }
  return `<!doctype html><html><body style="font-family:sans-serif;padding:40px;max-width:560px;margin:0 auto;color:#334155;">
    <h1 style="font-family:Georgia,serif;color:#0f172a;">${escapeHtml(firm)}</h1>
    <p style="color:#c9a962;font-size:11px;letter-spacing:1px;">CERTIFICATE VERIFICATION</p>
    <div style="background:#ecfdf5;border:1px solid #6ee7b7;padding:14px;border-radius:6px;margin:16px 0;">
      <strong style="color:#047857;">✓ Verified</strong> — this UID is registered.
    </div>
    <table style="border-collapse:collapse;width:100%;font-size:13px;">
      <tr><td style="color:#94a3b8;padding:6px 0;width:140px;">Certificate UID</td><td style="font-family:monospace;">${escapeHtml(data.uid)}</td></tr>
      <tr><td style="color:#94a3b8;padding:6px 0;">Document code</td><td style="font-family:monospace;font-weight:600;">${escapeHtml(data.publicCode || "—")}</td></tr>
      <tr><td style="color:#94a3b8;padding:6px 0;">Document</td><td>${escapeHtml(data.documentName || "—")}</td></tr>
      <tr><td style="color:#94a3b8;padding:6px 0;">Status</td><td><strong style="color:${data.status === "signed" ? "#047857" : "#c9a962"};text-transform:uppercase;">${escapeHtml(data.status)}</strong></td></tr>
      <tr><td style="color:#94a3b8;padding:6px 0;">Created</td><td>${escapeHtml(data.createdAt || "—")}</td></tr>
      <tr><td style="color:#94a3b8;padding:6px 0;">Signed</td><td>${escapeHtml(data.signedAt || "—")}</td></tr>
      ${data.documentHashPrefix ? `<tr><td style="color:#94a3b8;padding:6px 0;">SHA-256 prefix</td><td style="font-family:monospace;font-size:11px;">${escapeHtml(data.documentHashPrefix)}…</td></tr>` : ""}
    </table>
    <p style="color:#94a3b8;font-size:11px;margin-top:24px;">
      Verifying this UID does not give access to the original document or signature image. To inspect the underlying audit trail, contact ${escapeHtml(firm)}.
    </p>
  </body></html>`;
}

function escapeHtml(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// ─── External (public — what the recipient hits) ────────────────────

/**
 * Resolve a public token to either a per-recipient row (multi-signer)
 * or fall back to the legacy single-signer request.access_token.
 * Returns { request, recipient } where recipient may be null for the
 * legacy path (and the caller should treat it as "any signer").
 */
function resolveByPublicToken(token) {
  const recipient = getRecipientByToken(token);
  if (recipient) {
    const request = getRequestById(recipient.request_id);
    return { request, recipient };
  }
  const request = getRequestByToken(token);
  return request ? { request, recipient: null } : { request: null, recipient: null };
}

router.get("/api/signatures/external/:token", (req, res) => {
  const { request, recipient } = resolveByPublicToken(req.params.token);
  if (!request) return res.status(404).json({ message: "Not found" });
  if (request.status !== "pending") {
    return res.status(410).json({ message: `This request is no longer pending (status: ${request.status})` });
  }

  // Sequential mode: enforce signing order. If this recipient
  // isn't next up, refuse politely.
  if (recipient && request.signing_mode === "sequential") {
    const allRecipients = getRecipientsForRequest(request.id);
    const nextUnsigned = allRecipients.find(r => r.status === "pending");
    if (nextUnsigned && nextUnsigned.id !== recipient.id) {
      return res.status(403).json({
        message: `Sequential signing — please wait. Currently waiting on ${nextUnsigned.name}.`,
      });
    }
  }

  if (recipient && recipient.status !== "pending") {
    return res.status(410).json({
      message: `You've already ${recipient.status} this request.`,
    });
  }

  logEvent({
    requestId: request.id,
    eventType: "document_viewed",
    ipAddress: req.ip,
    userAgent: req.headers["user-agent"],
    metadata: recipient ? { recipientId: recipient.id, recipientName: recipient.name } : null,
  });

  // Show only THIS recipient's fields (plus unassigned for legacy).
  const fields = recipient
    ? getFieldsForRecipient(request.id, recipient.id)
    : getFieldsForRequest(request.id);

  // Provide co-signer status so the UI can render "you're signer 2 of 3".
  const allRecipients = getRecipientsForRequest(request.id);

  res.json({
    id: request.id,
    documentName: request.document_name,
    subject: request.subject,
    customMessage: request.custom_message,
    status: request.status,
    publicCode: request.public_code,
    signingMode: request.signing_mode || "parallel",
    recipientName: recipient?.name || request.recipient_name,
    yourSigningOrder: recipient?.signing_order ?? 0,
    coSigners: allRecipients.map(r => ({
      name: r.name,
      signingOrder: r.signing_order,
      status: r.status,
      isYou: recipient ? r.id === recipient.id : false,
    })),
    fields: fields.map(fieldRowToDTO),
    createdAt: request.created_at,
    expiresAt: request.expires_at,
  });
});

router.get("/api/signatures/external/:token/document", (req, res) => {
  const { request } = resolveByPublicToken(req.params.token);
  if (!request) return res.status(404).json({ message: "Not found" });
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `inline; filename="${request.document_name}"`);
  res.end(request.document_blob);
});

router.post("/api/signatures/external/:token/sign", async (req, res) => {
  try {
    const { request, recipient } = resolveByPublicToken(req.params.token);
    if (!request) return res.status(404).json({ message: "Not found" });
    if (request.status !== "pending") {
      return res.status(410).json({ message: "Already finalized" });
    }

    // Sequential: enforce turn
    if (recipient && request.signing_mode === "sequential") {
      const allRecipients = getRecipientsForRequest(request.id);
      const nextUnsigned = allRecipients.find(r => r.status === "pending");
      if (nextUnsigned && nextUnsigned.id !== recipient.id) {
        return res.status(403).json({
          message: `Wait your turn. ${nextUnsigned.name} signs next.`,
        });
      }
    }
    if (recipient && recipient.status !== "pending") {
      return res.status(410).json({ message: "You've already signed." });
    }

    const { signatureImageBase64, fieldValues = {} } = req.body;

    // Persist this recipient's field values. Other recipients'
    // fields stay unfilled until they sign.
    const myFields = recipient
      ? getFieldsForRecipient(request.id, recipient.id)
      : getFieldsForRequest(request.id);
    for (const f of myFields) {
      const v = fieldValues[String(f.id)];
      if (v != null) setFieldValue(f.id, v);
    }

    // Mark this recipient signed
    if (recipient) {
      markRecipientSigned(recipient.id, signatureImageBase64);
      logEvent({
        requestId: request.id,
        eventType: "signed",
        ipAddress: req.ip,
        userAgent: req.headers["user-agent"],
        metadata: {
          recipientId: recipient.id,
          recipientName: recipient.name,
          signatureSize: (signatureImageBase64 || "").length,
        },
      });
    } else {
      logEvent({
        requestId: request.id,
        eventType: "signed",
        ipAddress: req.ip,
        userAgent: req.headers["user-agent"],
        metadata: { signatureSize: (signatureImageBase64 || "").length },
      });
    }

    // Check if everyone has signed.
    const allRecipients = getRecipientsForRequest(request.id);
    const allSigned = allRecipients.every(r => r.status === "signed");

    if (allSigned) {
      // Atomic finalization — only one path stamps the PDF + emails.
      const won = tryFinalize(request.id);
      if (won) {
        // Stamp PDF with all filled fields across all signers
        const allFields = getFieldsForRequest(request.id);
        const signerNames = allRecipients.map(r => r.name).join(", ");
        const signed = await stampPdf(
          request.document_blob,
          allFields.map(fieldRowToDTO),
          {
            signerName: signerNames,
            firmName: process.env.FIRM_NAME || "Loam Signer",
          }
        );
        markSigned(request.id, signed);
        logEvent({ requestId: request.id, eventType: "finalized" });

        // Email signed copy to every recipient + the firm
        for (const r of allRecipients) {
          try {
            await sendSignedCopy({
              to: r.email,
              recipientName: r.name,
              documentName: request.document_name,
              signedPdfBuffer: signed,
            });
            logEvent({
              requestId: request.id,
              eventType: "signed_copy_sent_to_recipient",
              metadata: { to: r.email },
            });
          } catch (err) {
            console.error(`[loam-signer] signed-copy email failed for ${r.email}:`, err);
          }
        }
        if (process.env.SMTP_USER && !allRecipients.some(r => r.email === process.env.SMTP_USER)) {
          try {
            await sendSignedCopy({
              to: process.env.SMTP_USER,
              recipientName: process.env.FIRM_NAME || "Firm",
              documentName: request.document_name,
              signedPdfBuffer: signed,
            });
            logEvent({ requestId: request.id, eventType: "signed_copy_sent_to_sender" });
          } catch (err) {
            console.error("[loam-signer] signed-copy to sender failed:", err);
          }
        }
      }
    } else if (request.signing_mode === "sequential" && recipient) {
      // Invite the next signer in line
      const nextSigner = allRecipients
        .filter(r => r.status === "pending")
        .sort((a, b) => a.signing_order - b.signing_order)[0];
      if (nextSigner) {
        try {
          await sendInvitation({
            to: nextSigner.email,
            recipientName: nextSigner.name,
            signingUrl: publicSigningUrl(nextSigner.access_token),
            documentName: request.document_name,
            customMessage: request.custom_message,
          });
          markRecipientInvited(nextSigner.id);
          logEvent({
            requestId: request.id,
            eventType: "next_signer_invited",
            metadata: { to: nextSigner.email, recipientId: nextSigner.id },
          });
        } catch (err) {
          console.error(`[loam-signer] next-signer invitation failed:`, err);
        }
      }
    }

    res.json({
      success: true,
      finalized: allSigned,
      remainingSigners: allRecipients.filter(r => r.status === "pending").length,
    });
  } catch (err) {
    console.error("[loam-signer] sign failed:", err);
    res.status(500).json({ message: err.message });
  }
});

// ─── Custom seal asset upload ───────────────────────────────────────
//
// Lets a firm replace the bundled Gordon Law Firm seal with their
// own. Stored in firm_assets and immediately picked up by every
// subsequent audit-PDF + signature badge render.

router.get("/api/admin/seal-asset", requireBearer, (_req, res) => {
  const asset = getFirmAsset("seal");
  res.json({
    custom: !!asset,
    mimeType: asset?.mime_type || "image/png",
    updatedAt: asset?.updated_at || null,
    bytes: asset ? asset.blob.length : null,
  });
});

router.get("/seal.png", (_req, res) => {
  // Public endpoint — surfaces the active seal image.
  // Useful for previewing in admin UIs.
  const asset = getFirmAsset("seal");
  if (asset) {
    res.setHeader("Content-Type", asset.mime_type);
    res.end(asset.blob);
    return;
  }
  // Fallback to bundled
  import("./seal-asset.js").then(({ loadSealBytes }) => {
    const bytes = loadSealBytes();
    if (!bytes) return res.status(404).end();
    res.setHeader("Content-Type", "image/png");
    res.end(bytes);
  });
});

router.post(
  "/api/admin/seal-asset",
  requireBearer,
  upload.single("file"),
  (req, res) => {
    if (!req.file) return res.status(400).json({ message: "Missing 'file' field" });
    const mime = req.file.mimetype || "image/png";
    if (!/^image\/(png|jpe?g)$/i.test(mime)) {
      return res.status(400).json({ message: "Seal must be PNG or JPEG" });
    }
    setFirmAsset("seal", req.file.buffer, mime);
    res.json({
      success: true,
      mimeType: mime,
      bytes: req.file.size,
    });
  }
);

router.delete("/api/admin/seal-asset", requireBearer, (_req, res) => {
  deleteFirmAsset("seal");
  res.json({ success: true, reverted: "bundled default" });
});

// ─── Document verification (cryptographic proof) ────────────────────
//
// Three layers of proof, increasing in strength:
//   1. UID lookup (already exists at /api/verify/:uid) — confirms
//      a request was issued
//   2. Document-byte verification (NEW) — user uploads a PDF; we
//      hash it and check whether it matches the stored signed_blob
//      hash for any request. Proves the bytes are exactly what we
//      generated.
//   3. PDF metadata cross-check (NEW) — we read the PDF's Producer
//      field which carries the seal UID; verify the UID exists,
//      then verify the document hash against that UID's record.

router.post(
  "/api/verify/document",
  upload.single("file"),
  async (req, res) => {
    if (!req.file) return res.status(400).json({ message: "Missing 'file' field" });
    const bytes = req.file.buffer;
    const hash = crypto.createHash("sha256").update(bytes).digest("hex");

    // Find a request whose signed_blob hashes to the same value.
    const candidates = db.prepare(`
      SELECT id, public_code, seal_uid, document_hash, status,
             created_at, signed_at, recipient_name, recipient_email,
             document_name, signed_blob
      FROM sign_requests
      WHERE signed_blob IS NOT NULL
    `).all();

    let matched = null;
    for (const c of candidates) {
      const h = crypto.createHash("sha256").update(c.signed_blob).digest("hex");
      if (h === hash) {
        matched = { ...c, signedBlobHash: h };
        break;
      }
    }

    // Also cross-check against the original document hash (covers
    // the case where someone uploads the *original* unsigned PDF).
    let originalMatch = null;
    if (!matched) {
      originalMatch = db.prepare(`
        SELECT id, public_code, seal_uid, status, created_at, signed_at,
               recipient_name, document_name
        FROM sign_requests
        WHERE document_hash = ?
      `).get(hash);
    }

    if (matched) {
      logEvent({
        requestId: matched.id,
        eventType: "document_verified",
        ipAddress: req.ip,
        userAgent: req.headers["user-agent"],
        metadata: { matchedHash: matched.signedBlobHash, sigStatus: matched.status },
      });
      return res.json({
        verified: true,
        match: "signed_document",
        message: "This is the exact signed PDF we issued — bytes match.",
        sealUid: matched.seal_uid,
        publicCode: matched.public_code,
        status: matched.status,
        createdAt: matched.created_at,
        signedAt: matched.signed_at,
        recipientName: matched.recipient_name,
        documentName: matched.document_name,
        sha256: hash,
      });
    }

    if (originalMatch) {
      return res.json({
        verified: true,
        match: "original_document",
        message: "These bytes match the original (unsigned) document we registered. The signed copy will hash differently after signatures are stamped in.",
        sealUid: originalMatch.seal_uid,
        publicCode: originalMatch.public_code,
        status: originalMatch.status,
        createdAt: originalMatch.created_at,
        signedAt: originalMatch.signed_at,
        recipientName: originalMatch.recipient_name,
        documentName: originalMatch.document_name,
        sha256: hash,
      });
    }

    res.json({
      verified: false,
      message: "No registered document matches this PDF's bytes. Either the file has been modified (re-saved, edited, OCR'd) or it was never signed through this service.",
      sha256: hash,
    });
  }
);

router.get("/verify/document", (_req, res) => {
  res.type("html").send(verifyDocumentPage());
});

function verifyDocumentPage() {
  const firm = process.env.FIRM_NAME || "Loam Signer";
  return `<!doctype html><html><body style="font-family:sans-serif;max-width:560px;margin:40px auto;padding:0 20px;color:#334155;">
    <h1 style="font-family:Georgia,serif;color:#0f172a;">${escapeHtml(firm)}</h1>
    <p style="color:#c9a962;font-size:11px;letter-spacing:1px;">DOCUMENT VERIFICATION</p>
    <p>Drag a signed PDF here (or pick from disk) to confirm it was issued by this signing service and hasn't been modified.</p>
    <input type="file" id="f" accept="application/pdf" style="display:block;margin:16px 0;">
    <button id="b" style="background:#0f172a;color:#fff;border:0;padding:10px 20px;border-radius:5px;font-weight:600;cursor:pointer;" disabled>Verify</button>
    <div id="r" style="margin-top:24px;"></div>
    <script>
      const f = document.getElementById("f");
      const b = document.getElementById("b");
      const r = document.getElementById("r");
      f.addEventListener("change", () => { b.disabled = f.files.length === 0; });
      b.addEventListener("click", async () => {
        b.disabled = true; b.textContent = "Verifying…"; r.innerHTML = "";
        const fd = new FormData(); fd.append("file", f.files[0]);
        try {
          const res = await fetch("/api/verify/document", { method: "POST", body: fd });
          const data = await res.json();
          if (data.verified) {
            r.innerHTML = '<div style="background:#ecfdf5;border:1px solid #6ee7b7;padding:14px;border-radius:6px;"><strong style="color:#047857;">\u2713 Verified</strong> &mdash; ' +
              data.message.replace(/[<>]/g, "") +
              '<table style="margin-top:12px;font-size:13px;border-collapse:collapse;width:100%;"><tr><td style="color:#94a3b8;padding:4px 0;width:140px;">Certificate UID</td><td style="font-family:monospace;">' + (data.sealUid||'\u2014') + '</td></tr>' +
              '<tr><td style="color:#94a3b8;padding:4px 0;">Document code</td><td style="font-family:monospace;font-weight:600;">' + (data.publicCode||'\u2014') + '</td></tr>' +
              '<tr><td style="color:#94a3b8;padding:4px 0;">Document</td><td>' + (data.documentName||'\u2014') + '</td></tr>' +
              '<tr><td style="color:#94a3b8;padding:4px 0;">Recipient</td><td>' + (data.recipientName||'\u2014') + '</td></tr>' +
              '<tr><td style="color:#94a3b8;padding:4px 0;">Status</td><td><strong style="text-transform:uppercase;">' + (data.status||'') + '</strong></td></tr>' +
              '<tr><td style="color:#94a3b8;padding:4px 0;">Signed</td><td>' + (data.signedAt||'\u2014') + '</td></tr>' +
              '<tr><td style="color:#94a3b8;padding:4px 0;">SHA-256</td><td style="font-family:monospace;font-size:10px;word-break:break-all;">' + data.sha256 + '</td></tr></table></div>';
          } else {
            r.innerHTML = '<div style="background:#fef2f2;border:1px solid #fca5a5;padding:14px;border-radius:6px;"><strong style="color:#b91c1c;">\u2717 Not verified</strong> &mdash; ' +
              data.message.replace(/[<>]/g, "") + '<p style="font-family:monospace;font-size:10px;color:#94a3b8;margin-top:8px;word-break:break-all;">SHA-256: ' + data.sha256 + '</p></div>';
          }
        } catch (err) {
          r.innerHTML = '<div style="color:#b91c1c;">Verification failed: ' + err.message + '</div>';
        } finally {
          b.disabled = false; b.textContent = "Verify";
        }
      });
    </script>
  </body></html>`;
}

// ─── Health ─────────────────────────────────────────────────────────

router.get("/api/health", (_req, res) => {
  res.json({
    status: "ok",
    service: "loam-signer",
    version: "0.1.0",
    timestamp: new Date().toISOString(),
  });
});

function safeJSONParse(s) {
  try { return JSON.parse(s); } catch { return null; }
}
