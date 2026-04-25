// LoamSigner — outbound email via SMTP.
//
// Uses nodemailer + whatever SMTP server you configure in env.
// Most users will point this at Gmail (with an App Password) or
// Outlook. Self-hosted SMTP servers also work fine.
//
// Two templates:
//   - sendInvitation  → "you've been asked to sign X" + signing link
//   - sendSignedCopy  → after a recipient signs, sender + recipient
//                       both receive the signed PDF as attachment

import nodemailer from "nodemailer";

let transporter = null;

function getTransporter() {
  if (transporter) return transporter;

  const host = process.env.SMTP_HOST;
  const port = Number(process.env.SMTP_PORT || 587);
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;

  if (!host || !user || !pass) {
    throw new Error("SMTP_HOST, SMTP_USER, SMTP_PASS env vars are required to send email.");
  }

  transporter = nodemailer.createTransport({
    host,
    port,
    secure: port === 465,        // true for 465, false (STARTTLS) for 587
    auth: { user, pass },
  });
  return transporter;
}

const FROM = () =>
  process.env.SMTP_FROM ||
  `${process.env.FIRM_NAME || "Loam Signer"} <${process.env.SMTP_USER}>`;

const FIRM_NAME = () => process.env.FIRM_NAME || "Your firm";
const FIRM_LOCATION = () => process.env.FIRM_LOCATION || "";

function escapeHtml(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function emailLayout(title, bodyHtml) {
  const firm = escapeHtml(FIRM_NAME());
  const loc = escapeHtml(FIRM_LOCATION());
  return `<!doctype html><html><body style="margin:0;padding:0;background:#f8fafc;">
    <div style="font-family:'Helvetica Neue',Arial,sans-serif;max-width:600px;margin:0 auto;padding:40px 20px;">
      <div style="background:#0f172a;padding:24px 28px;text-align:center;border-radius:8px 8px 0 0;">
        <h1 style="font-family:Georgia,serif;color:#fff;font-size:20px;margin:0;">${firm}</h1>
        <p style="color:#c9a962;font-size:11px;margin:6px 0 0;letter-spacing:1px;">${escapeHtml(title)}</p>
      </div>
      <div style="background:#fff;padding:28px;border:1px solid #e2e8f0;border-top:none;">
        ${bodyHtml}
      </div>
      <div style="background:#f1f5f9;padding:14px 28px;border-radius:0 0 8px 8px;border:1px solid #e2e8f0;border-top:none;text-align:center;">
        <p style="color:#94a3b8;font-size:10px;margin:0;">${firm}${loc ? " · " + loc : ""}</p>
      </div>
    </div>
  </body></html>`;
}

export async function sendInvitation({
  to,
  recipientName,
  signingUrl,
  documentName,
  customMessage,
}) {
  const safeName = escapeHtml(recipientName);
  const safeDoc = escapeHtml(documentName);
  const safeMsg = customMessage ? escapeHtml(customMessage) : "";
  const html = emailLayout("REQUEST FOR SIGNATURE", `
    <p style="color:#334155;font-size:14px;margin:0 0 14px;">Hello ${safeName},</p>
    <p style="color:#334155;font-size:14px;margin:0 0 14px;">
      ${escapeHtml(FIRM_NAME())} has asked you to sign <strong>${safeDoc}</strong>.
    </p>
    ${safeMsg
      ? `<p style="color:#334155;font-size:13px;margin:0 0 16px;padding:10px;background:#f8fafc;border-left:3px solid #c9a962;border-radius:4px;">${safeMsg}</p>`
      : ""}
    <div style="text-align:center;margin:22px 0;">
      <a href="${signingUrl}" style="background:#c9a962;color:#fff;padding:13px 32px;border-radius:6px;text-decoration:none;font-weight:600;font-size:15px;display:inline-block;">
        Open and sign
      </a>
    </div>
    <p style="color:#64748b;font-size:12px;margin:22px 0 0;">
      This link is private. Open it on any device with a modern browser.
    </p>
  `);

  const result = await getTransporter().sendMail({
    from: FROM(),
    to,
    subject: `Signature requested — ${documentName}`,
    html,
  });
  return result;
}

export async function sendSignedCopy({
  to,
  recipientName,
  documentName,
  signedPdfBuffer,
}) {
  const safeName = escapeHtml(recipientName);
  const safeDoc = escapeHtml(documentName);
  const html = emailLayout("SIGNED COPY", `
    <p style="color:#334155;font-size:14px;margin:0 0 14px;">Hello ${safeName},</p>
    <p style="color:#334155;font-size:14px;margin:0 0 14px;">
      <strong>${safeDoc}</strong> has been signed. Your copy is attached for your records.
    </p>
    <p style="color:#64748b;font-size:12px;margin:22px 0 0;">
      The audit trail is preserved on the signing service. Contact ${escapeHtml(FIRM_NAME())} if you need additional details.
    </p>
  `);

  return getTransporter().sendMail({
    from: FROM(),
    to,
    subject: `Signed: ${documentName}`,
    html,
    attachments: [
      {
        filename: documentName.replace(/\.pdf$/i, "") + " (signed).pdf",
        content: signedPdfBuffer,
        contentType: "application/pdf",
      },
    ],
  });
}
