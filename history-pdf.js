// LoamSigner — Audit-trail PDF generator.
//
// Ported 1:1 from the Portal's history-pdf.ts. Same layout, same
// verification hash algorithm, same seal placement.
//
// The seal image (assets/seal.png) is embedded top-right of page 1.
// Below it: the public code + UID. Bottom of every page: the
// SHA-256 verification hash + a verify-this-at URL pointing back to
// /verify/<short-hash> (which the route handler maps to the public
// /api/verify/:uid lookup).

import { PDFDocument, rgb, StandardFonts } from "pdf-lib";
import { format } from "date-fns";
import crypto from "node:crypto";
import { loadSealBytes, loadSealMime } from "./seal-asset.js";

export const EVENT_LABELS = {
  created: "Signature Request Created",
  email_sent: "Email Sent to Recipient",
  email_resent: "Invitation Email Resent",
  email_failed: "Email Send Failed",
  email_opened: "Email Opened",
  link_clicked: "Sign Link Clicked",
  document_viewed: "Document Viewed",
  field_filled: "Field Filled",
  signed: "Document Signed",
  signed_copy_sent_to_recipient: "Signed Copy Sent to Recipient",
  signed_copy_sent_to_sender: "Signed Copy Sent to Sender",
  declined: "Signature Declined",
  voided: "Signature Voided",
  deleted: "Signature Deleted",
};

/**
 * Deterministic SHA-256 hash of the canonical event history.
 * Tamper-evident: any change to the underlying data produces a
 * different hash.
 */
export function computeHistoryHash(input) {
  const canonical = {
    id: input.signatureRequestId,
    code: input.publicCode,
    sealUid: input.sealUid || null,
    docHash: input.documentHash || null,
    doc: input.documentName,
    recipient: input.recipientName,
    email: input.recipientEmail,
    status: input.status,
    createdAt: new Date(input.createdAt).toISOString(),
    signedAt: input.signedAt ? new Date(input.signedAt).toISOString() : null,
    events: input.events.map((e) => ({
      type: e.eventType,
      at: new Date(e.occurredAt).toISOString(),
      ip: e.ipAddress,
      ua: e.userAgent,
    })),
  };
  return crypto.createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
}

function fmt(d) {
  if (!d) return "—";
  return format(new Date(d), "MMM d, yyyy 'at' h:mm:ss a");
}

function parseBrowser(ua) {
  if (!ua) return "—";
  if (ua.includes("Chrome") && !ua.includes("Edg")) return "Chrome";
  if (ua.includes("Safari") && !ua.includes("Chrome")) return "Safari";
  if (ua.includes("Firefox")) return "Firefox";
  if (ua.includes("Edg")) return "Edge";
  return ua.substring(0, 40);
}

export async function generateHistoryPdf(input) {
  const pdf = await PDFDocument.create();
  const helvetica = await pdf.embedFont(StandardFonts.Helvetica);
  const helveticaBold = await pdf.embedFont(StandardFonts.HelveticaBold);

  let page = pdf.addPage([612, 792]);
  const { width: pageW, height: pageH } = page.getSize();
  const margin = 50;
  let y = pageH - margin;

  const text = (str, x, yPos, opts = {}) => {
    const f = opts.bold ? helveticaBold : helvetica;
    page.drawText(str, {
      x, y: yPos,
      size: opts.size ?? 10,
      font: f,
      color: opts.color || rgb(0.1, 0.1, 0.2),
    });
  };

  const line = (y1, color = rgb(0.85, 0.85, 0.85)) => {
    page.drawLine({
      start: { x: margin, y: y1 },
      end: { x: pageW - margin, y: y1 },
      thickness: 0.5,
      color,
    });
  };

  const ensureSpace = (needed) => {
    if (y - needed < margin + 60) {
      page = pdf.addPage([612, 792]);
      y = pageH - margin;
    }
  };

  const historyHash = computeHistoryHash(input);
  const shortHash = historyHash.substring(0, 16).toUpperCase();
  const generatedAt = new Date();

  // ─── Header ───
  const firmName = process.env.FIRM_NAME || "Loam Signer";
  const portalHost =
    (process.env.PUBLIC_URL || "")
      .replace(/^https?:\/\//, "")
      .replace(/\/$/, "") || "loam-signer.local";

  text(firmName, margin, y, { size: 20, bold: true, color: rgb(0.06, 0.09, 0.16) });
  y -= 24;
  text("Signature Audit Trail", margin, y, { size: 12, color: rgb(0.79, 0.66, 0.38) });
  y -= 24;
  line(y);
  y -= 20;

  // ─── Summary block ───
  text("SIGNATURE REQUEST SUMMARY", margin, y, { size: 9, bold: true, color: rgb(0.4, 0.4, 0.45) });
  y -= 16;

  const addSummaryRow = (label, value) => {
    text(label, margin, y, { size: 9, color: rgb(0.45, 0.45, 0.5) });
    text(value, margin + 130, y, { size: 10 });
    y -= 14;
  };

  addSummaryRow("Document Code:", input.publicCode);
  addSummaryRow("Certificate UID:", input.sealUid || "—");
  addSummaryRow("Document:", String(input.documentName || "").substring(0, 60));
  if (input.documentHash) {
    addSummaryRow("Document Hash:", input.documentHash.substring(0, 32) + "…");
  }
  addSummaryRow("Recipient:", input.recipientName || "—");
  if (input.recipientEmail) addSummaryRow("Email:", input.recipientEmail);
  addSummaryRow("Status:", String(input.status || "").toUpperCase());
  addSummaryRow("Created:", fmt(input.createdAt));
  if (input.signedAt) addSummaryRow("Signed:", fmt(input.signedAt));

  y -= 10;
  line(y);
  y -= 20;

  // ─── Event timeline ───
  text("EVENT TIMELINE", margin, y, { size: 9, bold: true, color: rgb(0.4, 0.4, 0.45) });
  y -= 16;

  if (input.events.length === 0) {
    text("No events recorded.", margin, y, { size: 10, color: rgb(0.5, 0.5, 0.55) });
    y -= 16;
  } else {
    for (const event of input.events) {
      ensureSpace(55);
      const label = EVENT_LABELS[event.eventType] || event.eventType;
      text(label, margin, y, { size: 11, bold: true });
      y -= 14;
      text(fmt(event.occurredAt), margin, y, { size: 9, color: rgb(0.5, 0.5, 0.55) });
      y -= 12;
      if (event.ipAddress) {
        text(`IP: ${event.ipAddress}`, margin + 12, y, { size: 8, color: rgb(0.4, 0.4, 0.45) });
        y -= 11;
      }
      if (event.userAgent) {
        text(`Browser: ${parseBrowser(event.userAgent)}`, margin + 12, y, { size: 8, color: rgb(0.4, 0.4, 0.45) });
        y -= 11;
      }
      y -= 6;
    }
  }

  // ─── Embed the official seal image on first page, top-right ───
  // Honors custom-uploaded seal first; falls back to bundled default.
  const firstPage = pdf.getPage(0);
  try {
    const sealBytes = loadSealBytes();
    if (!sealBytes) throw new Error("no seal asset available");
    const mime = loadSealMime();
    const sealImage = mime.includes("jpeg") || mime.includes("jpg")
      ? await pdf.embedJpg(sealBytes)
      : await pdf.embedPng(sealBytes);

    const sealSize = 140;
    const sealX = pageW - sealSize - 20;
    const sealY = pageH - sealSize - 20;

    firstPage.drawImage(sealImage, {
      x: sealX, y: sealY, width: sealSize, height: sealSize,
    });

    const codeText = input.publicCode || "";
    const uidText = input.sealUid || "";
    const codeWidth = helveticaBold.widthOfTextAtSize(codeText, 7);
    const sealCenterX = sealX + sealSize / 2;

    firstPage.drawText(codeText, {
      x: sealCenterX - codeWidth / 2, y: sealY - 10,
      size: 7, font: helveticaBold, color: rgb(0.06, 0.09, 0.16),
    });
    if (uidText) {
      const uidWidth = helvetica.widthOfTextAtSize(uidText, 5);
      firstPage.drawText(uidText, {
        x: sealCenterX - uidWidth / 2, y: sealY - 18,
        size: 5, font: helvetica, color: rgb(0.45, 0.45, 0.5),
      });
    }
  } catch (sealErr) {
    console.error("[loam-signer] failed to embed seal image:", sealErr);
    firstPage.drawText("CERTIFICATE OF AUTHENTICITY", {
      x: pageW - 200, y: pageH - 40,
      size: 8, font: helveticaBold, color: rgb(0.06, 0.09, 0.16),
    });
  }

  // ─── Verification footer on every page ───
  const totalPages = pdf.getPageCount();
  for (let i = 0; i < totalPages; i++) {
    const p = pdf.getPage(i);
    const { width: w } = p.getSize();
    p.drawLine({
      start: { x: margin, y: 50 },
      end: { x: w - margin, y: 50 },
      thickness: 0.5,
      color: rgb(0.85, 0.85, 0.85),
    });
    p.drawText("VERIFICATION HASH (SHA-256)", {
      x: margin, y: 38,
      size: 7, font: helveticaBold, color: rgb(0.4, 0.4, 0.45),
    });
    p.drawText(historyHash, {
      x: margin, y: 28,
      size: 6, font: helvetica, color: rgb(0.3, 0.3, 0.35),
    });
    const verifyURL = input.sealUid
      ? `${portalHost}/verify/${input.sealUid}`
      : `${portalHost}/verify/${shortHash}`;
    p.drawText(
      `Generated ${format(generatedAt, "MMMM d, yyyy 'at' h:mm:ss a")} — Verify at ${verifyURL}`,
      {
        x: margin, y: 18,
        size: 6, font: helvetica, color: rgb(0.5, 0.5, 0.55),
      }
    );
    p.drawText(`Page ${i + 1} of ${totalPages}`, {
      x: w - margin - 50, y: 18,
      size: 6, font: helvetica, color: rgb(0.5, 0.5, 0.55),
    });
  }

  // PDF metadata
  pdf.setTitle(`Signature Audit Trail ${input.publicCode || ""}`);
  pdf.setAuthor(`${firmName} — Loam Signer`);
  pdf.setSubject("Signature Audit Trail");
  if (input.sealUid && input.publicCode) {
    pdf.setKeywords([input.publicCode, input.sealUid, `hash-${shortHash}`]);
  }
  pdf.setCreator(`${firmName} — Loam Signer`);
  pdf.setProducer(`Loam Signer Audit v0.1${input.sealUid ? ` (seal ${input.sealUid})` : ""}`);

  const bytes = await pdf.save();
  return Buffer.from(bytes);
}
