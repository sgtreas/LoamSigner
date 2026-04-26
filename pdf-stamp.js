// LoamSigner — PDF stamping.
//
// Takes the original PDF + the placed fields with their captured
// values and produces a signed PDF. Coordinate handling matches
// the Portal's pdf-signer.ts: percent-based input, top-left origin
// from the editor, flipped to PDF's bottom-left origin here.
//
// Field types:
//   - signature / initials → embed PNG image (from data URL)
//   - date / text          → draw text in Helvetica
//
// Plus an audit footer on the last page noting when + by whom.

import {
  PDFDocument,
  StandardFonts,
  rgb,
} from "pdf-lib";
import { loadSealBytes, loadSealMime } from "./seal-asset.js";

/**
 * Stamp signed values into the PDF.
 *
 * @param {Buffer} pdfBytes original PDF content.
 * @param {Array<{type: string, pageNumber: number,
 *   xPercent: number, yPercent: number,
 *   widthPercent: number, heightPercent: number,
 *   value: string|null}>} fields placed fields with captured values.
 * @param {Object} opts
 * @param {string} opts.signerName     for audit footer
 * @param {string} opts.firmName       for audit footer
 * @returns {Promise<Buffer>} signed PDF bytes.
 */
export async function stampPdf(pdfBytes, fields, opts = {}) {
  const pdf = await PDFDocument.load(pdfBytes);
  const helv = await pdf.embedFont(StandardFonts.Helvetica);
  const helvBold = await pdf.embedFont(StandardFonts.HelveticaBold);

  // Try to load the firm seal image for embedding next to signatures.
  // Honors custom-uploaded seal first; falls back to bundled default.
  let sealImage = null;
  try {
    const sealBytes = loadSealBytes();
    if (sealBytes) {
      const mime = loadSealMime();
      sealImage = mime.includes("jpeg") || mime.includes("jpg")
        ? await pdf.embedJpg(sealBytes)
        : await pdf.embedPng(sealBytes);
    }
  } catch (err) {
    console.warn("[loam-signer] seal embed failed for signature badge:", err.message);
  }

  const signedAt = new Date();
  const signedAtStr = signedAt.toLocaleDateString("en-US", {
    year: "numeric", month: "short", day: "numeric",
    hour: "2-digit", minute: "2-digit",
  });

  const pages = pdf.getPages();

  for (const field of fields) {
    if (!field.value) continue;
    const pageIdx = field.pageNumber - 1;
    if (pageIdx < 0 || pageIdx >= pages.length) continue;

    const page = pages[pageIdx];
    const { width: pageW, height: pageH } = page.getSize();

    const w = (field.widthPercent / 100) * pageW;
    const h = (field.heightPercent / 100) * pageH;
    const x = (field.xPercent / 100) * pageW;
    const yFromTop = (field.yPercent / 100) * pageH;
    const y = pageH - yFromTop - h;  // PDF y=0 at bottom

    if (field.type === "signature" || field.type === "initials") {
      const img = await embedDataURL(pdf, field.value);
      if (!img) continue;
      const scale = Math.min(w / img.width, h / img.height);
      const drawW = img.width * scale;
      const drawH = img.height * scale;
      page.drawImage(img, {
        x: x + (w - drawW) / 2,
        y: y + (h - drawH) / 2,
        width: drawW,
        height: drawH,
      });

      // ─── Verification badge below the signature ───
      // Mini seal image + "Digitally signed by [Name]" + timestamp.
      // Matches the Portal's pdf-signer.ts badge layout.
      const badgeY = y - 2;
      const badgeH = 22;
      const sealSize = 18;
      const nameStr = opts.signerName || "Signer";

      page.drawRectangle({
        x, y: badgeY - badgeH,
        width: w, height: badgeH,
        color: rgb(0.96, 0.97, 0.98),
        borderColor: rgb(0.85, 0.85, 0.88),
        borderWidth: 0.3,
      });

      if (sealImage) {
        page.drawImage(sealImage, {
          x: x + 2, y: badgeY - badgeH + 2,
          width: sealSize, height: sealSize,
        });
      }

      const textX = x + (sealImage ? sealSize + 4 : 4);
      page.drawText(`Digitally signed by ${nameStr}`, {
        x: textX, y: badgeY - 8,
        size: 5.5, font: helvBold, color: rgb(0.06, 0.09, 0.16),
      });
      page.drawText(signedAtStr, {
        x: textX, y: badgeY - 15,
        size: 4.5, font: helv, color: rgb(0.4, 0.4, 0.45),
      });
    } else if (field.type === "date") {
      const fontSize = Math.min(h * 0.7, 12);
      page.drawText(field.value, {
        x: x + 2,
        y: y + (h - fontSize) / 2,
        size: fontSize,
        font: helv,
        color: rgb(0.06, 0.09, 0.16),
      });
    } else if (field.type === "text") {
      const fontSize = Math.min(h * 0.6, 11);
      page.drawText(field.value, {
        x: x + 2,
        y: y + (h - fontSize) / 2,
        size: fontSize,
        font: helv,
        color: rgb(0.06, 0.09, 0.16),
        maxWidth: w - 4,
      });
    }
  }

  // Audit footer on the last page
  if (pages.length > 0) {
    const last = pages[pages.length - 1];
    const { width } = last.getSize();
    const footer = [
      "Electronically signed via",
      opts.firmName || "Loam Signer",
      "on",
      new Date().toISOString(),
    ].join(" ");
    last.drawText(footer, {
      x: 24,
      y: 18,
      size: 7,
      font: helvBold,
      color: rgb(0.55, 0.6, 0.66),
      maxWidth: width - 48,
    });
  }

  const outBytes = await pdf.save();
  return Buffer.from(outBytes);
}

async function embedDataURL(pdf, dataURL) {
  // dataURL looks like "data:image/png;base64,iVBOR…"
  const m = /^data:image\/(png|jpe?g);base64,(.+)$/i.exec(dataURL);
  if (!m) return null;
  const fmt = m[1].toLowerCase();
  const buf = Buffer.from(m[2], "base64");
  if (buf.length < 64) {
    // Implausibly small — likely a placeholder, not a real signature image.
    console.warn(`[loam-signer] skipping signature image: ${buf.length}B is too small to be a real PNG/JPEG`);
    return null;
  }
  try {
    if (fmt === "png") return await pdf.embedPng(buf);
    return await pdf.embedJpg(buf);
  } catch (err) {
    console.warn(`[loam-signer] could not embed signature image:`, err.message);
    return null;
  }
}
