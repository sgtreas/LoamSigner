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
import {
  insertRequest, insertField, logEvent,
  getRequestById, getRequestByToken, listRequests,
  getFieldsForRequest, setFieldValue,
  markSigned, markVoided, getEvents,
  nextSequence, getRequestBySealUid,
} from "./db.js";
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

// Create
router.post("/api/signatures", requireBearer, async (req, res) => {
  try {
    const {
      documentId,        // ignored — see documentBase64
      documentBase64,    // OUR addition: Loam-solo sends PDF inline
      subject,
      customMessage,
      recipientType,
      recipientName,
      recipientEmail,
      fields = [],
    } = req.body;

    if (!recipientEmail || !recipientName) {
      return res.status(400).json({ message: "recipientName + recipientEmail required" });
    }

    let pdfBuffer;
    if (documentBase64) {
      pdfBuffer = Buffer.from(documentBase64, "base64");
    } else {
      // No portal-backed document store in solo mode. Reject if
      // Loam didn't inline the PDF.
      return res.status(400).json({
        message: "Solo signer requires documentBase64 in the request body. Configure Loam to inline the PDF for signature requests.",
      });
    }

    const accessToken = newToken();
    const publicCode = "GLF-" + newPublicCode();
    const documentName = (subject || "Signature request").replace(/[^\w\-. ]/g, "_") + ".pdf";

    // Generate seal material — UID + document hash + deterministic
    // seal parameters. Same algorithm as Portal so a request created
    // here is verifiable with the same tooling.
    const documentHash = sha256(pdfBuffer);
    const docType = (subject || "DOC").replace(/[^a-zA-Z0-9]/g, "").toUpperCase().slice(0, 12) || "DOC";
    const today = new Date();
    const yyyymmdd = `${today.getFullYear()}${String(today.getMonth() + 1).padStart(2, "0")}${String(today.getDate()).padStart(2, "0")}`;
    const sequence = nextSequence(yyyymmdd, docType);
    const sealUid = generateSealUid(docType, today, sequence);
    const sealParams = computeSealParams(sealUid, documentHash);

    const requestId = insertRequest({
      accessToken, publicCode, documentName,
      documentBlob: pdfBuffer,
      subject, customMessage,
      recipientName, recipientEmail,
      expiresAt: null,
      sealUid, documentHash, sealParams, documentType: docType,
    });

    for (const f of fields) {
      insertField({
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
    }

    logEvent({ requestId, eventType: "created", metadata: { fields: fields.length } });

    // Fire the invitation email (don't fail the request if email errs)
    try {
      await sendInvitation({
        to: recipientEmail,
        recipientName,
        signingUrl: publicSigningUrl(accessToken),
        documentName,
        customMessage,
      });
      logEvent({ requestId, eventType: "email_sent" });
    } catch (err) {
      console.error("[loam-signer] invitation email failed:", err);
      logEvent({ requestId, eventType: "email_failed", metadata: { error: String(err.message) } });
    }

    res.status(201).json({
      id: requestId,
      subject,
      status: "pending",
      publicCode,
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
router.get("/verify/:uid", (req, res) => {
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

router.get("/api/signatures/external/:token", (req, res) => {
  const row = getRequestByToken(req.params.token);
  if (!row) return res.status(404).json({ message: "Not found" });
  if (row.status !== "pending") {
    return res.status(410).json({ message: `This request is no longer pending (status: ${row.status})` });
  }
  logEvent({
    requestId: row.id,
    eventType: "document_viewed",
    ipAddress: req.ip,
    userAgent: req.headers["user-agent"],
  });
  res.json({
    id: row.id,
    documentName: row.document_name,
    subject: row.subject,
    customMessage: row.custom_message,
    status: row.status,
    publicCode: row.public_code,
    recipientName: row.recipient_name,
    fields: getFieldsForRequest(row.id).map(fieldRowToDTO),
    createdAt: row.created_at,
    expiresAt: row.expires_at,
  });
});

router.get("/api/signatures/external/:token/document", (req, res) => {
  const row = getRequestByToken(req.params.token);
  if (!row) return res.status(404).json({ message: "Not found" });
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `inline; filename="${row.document_name}"`);
  res.end(row.document_blob);
});

router.post("/api/signatures/external/:token/sign", async (req, res) => {
  try {
    const row = getRequestByToken(req.params.token);
    if (!row) return res.status(404).json({ message: "Not found" });
    if (row.status !== "pending") {
      return res.status(410).json({ message: "Already finalized" });
    }
    const { signatureImageBase64, fieldValues = {} } = req.body;

    // Persist field values
    const fields = getFieldsForRequest(row.id);
    for (const f of fields) {
      const v = fieldValues[String(f.id)];
      if (v != null) setFieldValue(f.id, v);
    }
    // Re-fetch with values
    const filledFields = getFieldsForRequest(row.id);

    // Stamp PDF
    const signed = await stampPdf(
      row.document_blob,
      filledFields.map(fieldRowToDTO),
      {
        signerName: row.recipient_name,
        firmName: process.env.FIRM_NAME || "Loam Signer",
      }
    );
    markSigned(row.id, signed);

    logEvent({
      requestId: row.id,
      eventType: "signed",
      ipAddress: req.ip,
      userAgent: req.headers["user-agent"],
      metadata: { signatureSize: (signatureImageBase64 || "").length },
    });

    // Email signed copy to the recipient
    try {
      await sendSignedCopy({
        to: row.recipient_email,
        recipientName: row.recipient_name,
        documentName: row.document_name,
        signedPdfBuffer: signed,
      });
      logEvent({ requestId: row.id, eventType: "signed_copy_sent_to_recipient" });
    } catch (err) {
      console.error("[loam-signer] signed-copy email failed:", err);
    }

    // And to the firm's own inbox if SMTP_USER is set
    if (process.env.SMTP_USER && process.env.SMTP_USER !== row.recipient_email) {
      try {
        await sendSignedCopy({
          to: process.env.SMTP_USER,
          recipientName: process.env.FIRM_NAME || "Firm",
          documentName: row.document_name,
          signedPdfBuffer: signed,
        });
        logEvent({ requestId: row.id, eventType: "signed_copy_sent_to_sender" });
      } catch (err) {
        console.error("[loam-signer] signed-copy to sender failed:", err);
      }
    }

    res.json({ success: true });
  } catch (err) {
    console.error("[loam-signer] sign failed:", err);
    res.status(500).json({ message: err.message });
  }
});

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
