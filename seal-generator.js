/**
 * CERTIFICATE OF AUTHENTICITY SEAL SYSTEM
 *
 * Ported 1:1 from the Portal's seal-generator.ts. Same deterministic
 * variation, same structural layers, same look. The only difference:
 * the firm name on the curved ring is pulled from FIRM_NAME (env)
 * instead of hardcoded, and the UID prefix can be overridden via
 * SEAL_PREFIX (default "TGLF" — for Gordon Law Firm by default since
 * that's the canonical implementation; override per firm).
 *
 * Structural layers (DO NOT CHANGE):
 *   1. Outer boundary ring
 *   2. Inner security ring (microtext zone)
 *   3. Guilloché pattern field
 *   4. Radial tick / starburst layer
 *   5. Central emblem
 *   6. Bottom designation text
 */

import crypto from "node:crypto";
import { rgb, degrees } from "pdf-lib";

export const SEAL_SYMBOLS = ["TORCH", "SCALES", "KEY", "PILLAR", "G_MONOGRAM"];

export const SEAL_PREFIX = (process.env.SEAL_PREFIX || "TGLF")
  .toUpperCase()
  .replace(/[^A-Z0-9]/g, "")
  .slice(0, 8) || "TGLF";

export const FIRM_NAME_FOR_SEAL = () =>
  (process.env.FIRM_NAME || "The Gordon Law Firm, P.A.").toUpperCase();

/**
 * UID format: <PREFIX>-YYYYMMDD-DOCTYPE-NNNNN
 */
export function generateSealUid(documentType, date, sequence) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  const type =
    String(documentType || "")
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, "")
      .slice(0, 12) || "DOC";
  const seq = String(sequence).padStart(5, "0");
  return `${SEAL_PREFIX}-${year}${month}${day}-${type}-${seq}`;
}

/** Regex to validate UIDs in the same format. Used by /api/verify/:uid. */
export function uidRegex() {
  return new RegExp(`^${SEAL_PREFIX}-\\d{8}-[A-Z0-9]+-\\d{5}$`);
}

export function sha256(input) {
  const hash = crypto.createHash("sha256");
  hash.update(input);
  return hash.digest("hex");
}

/**
 * Derive deterministic seal parameters from UID + document hash.
 * Pulls each parameter from a distinct byte of the SHA-256 to avoid
 * correlated variation. Same input → same output.
 */
export function computeSealParams(uid, documentHash) {
  const h = crypto
    .createHash("sha256")
    .update(`${uid}::${documentHash}`)
    .digest();
  return {
    guillocheRings: 3 + (h[0] % 3),
    guillocheRadius1: 14 + (h[1] % 8),
    guillocheRadius2: 5 + (h[2] % 5),
    radialCount: [24, 36, 48][h[3] % 3],
    ringThicknessOuter: 1.8 + (h[4] % 3) * 0.3,
    ringThicknessInner: 0.5 + (h[5] % 3) * 0.15,
    rotationOffsetDegrees: (h[6] % 5) + 1,
    symbolIndex: h[7] % SEAL_SYMBOLS.length,
    imperfectionType: h[8] % 3,
    imperfectionValue: (h[9] % 3) + 1,
    imperfectionSeed: h[10],
  };
}

/**
 * Render the seal directly onto a PDF page using pdf-lib primitives.
 * Vector-native, scales perfectly at any size.
 */
export function drawSeal(page, cx, cy, outerR, opts) {
  const {
    uid,
    documentHash,
    params,
    regularFont,
    boldFont,
    serifFont,
    serifBoldFont,
    publicCode,
    firmName = FIRM_NAME_FOR_SEAL(),
  } = opts;

  const sealTextFont = serifBoldFont || serifFont || boldFont;
  const sealMonogramFont = serifBoldFont || boldFont;

  const navy = rgb(0.06, 0.09, 0.16);
  const gold = rgb(0.79, 0.66, 0.38);
  const gray = rgb(0.45, 0.45, 0.5);

  // Imperfection: subtle off-center offset
  let offsetX = 0;
  let offsetY = 0;
  if (params.imperfectionType === 0) {
    const angle = (params.imperfectionSeed / 255) * Math.PI * 2;
    offsetX = Math.cos(angle) * params.imperfectionValue * 0.3;
    offsetY = Math.sin(angle) * params.imperfectionValue * 0.3;
  }

  // ─── 1. Outer boundary ring ───
  page.drawCircle({
    x: cx, y: cy, size: outerR,
    borderColor: navy,
    borderWidth: params.ringThicknessOuter,
  });

  // ─── 2. Inner security ring (text zone) ───
  const ringOuterR = outerR - 4;
  const ringInnerR = outerR - 18;
  page.drawCircle({ x: cx, y: cy, size: ringOuterR, borderColor: navy, borderWidth: params.ringThicknessInner });
  page.drawCircle({ x: cx, y: cy, size: ringInnerR, borderColor: navy, borderWidth: params.ringThicknessInner });

  const ringMidR = (ringOuterR + ringInnerR) / 2;
  drawCurvedText(page, firmName, cx + offsetX, cy + offsetY, ringMidR,
    Math.PI / 2, Math.PI * 0.95, 9, sealTextFont, navy, "top");
  drawCurvedText(page, "CERTIFICATE OF AUTHENTICITY", cx + offsetX, cy + offsetY, ringMidR,
    -Math.PI / 2, Math.PI * 0.95, 9, sealTextFont, navy, "bottom");

  // 2c. Microtext: full UID + hash prefix along the ring's inside edge.
  const hashPrefix = (documentHash || "").substring(0, 8).toUpperCase();
  const microInner = `${uid} · SHA ${hashPrefix}`;
  drawCurvedText(page, microInner, cx + offsetX, cy + offsetY, ringInnerR - 2.5,
    -Math.PI / 2, Math.PI * 0.85, 2.6, regularFont, gray, "bottom");

  // ─── 3. Guilloché pattern field ───
  const guillocheBandR = ringInnerR - 6;
  const petalCount = params.radialCount / 2;
  const baseRotation = (params.rotationOffsetDegrees * Math.PI) / 180;
  for (let ring = 0; ring < params.guillocheRings; ring++) {
    const ringRadius = guillocheBandR - ring * 2.2;
    const petalR = (params.guillocheRadius2 + ring) * 0.35;
    for (let i = 0; i < petalCount; i++) {
      const angle = baseRotation + (i / petalCount) * Math.PI * 2 + ring * 0.15;
      const px = cx + offsetX + Math.cos(angle) * ringRadius;
      const py = cy + offsetY + Math.sin(angle) * ringRadius;
      page.drawCircle({ x: px, y: py, size: petalR, borderColor: gold, borderWidth: 0.25 });
    }
  }

  // ─── 4. Radial tick / starburst layer ───
  const tickOuter = ringInnerR - 3;
  const tickInner = tickOuter - 4;
  for (let i = 0; i < params.radialCount; i++) {
    const angle =
      (i / params.radialCount) * Math.PI * 2 +
      (params.rotationOffsetDegrees * Math.PI) / 180;
    const isImperfect =
      params.imperfectionType === 1 && i === params.imperfectionSeed % params.radialCount;
    const thickness = isImperfect ? 0.9 : 0.35;
    page.drawLine({
      start: {
        x: cx + offsetX + Math.cos(angle) * tickInner,
        y: cy + offsetY + Math.sin(angle) * tickInner,
      },
      end: {
        x: cx + offsetX + Math.cos(angle) * tickOuter,
        y: cy + offsetY + Math.sin(angle) * tickOuter,
      },
      thickness,
      color: navy,
    });
  }

  // ─── 5. Central emblem ───
  const emblemR = tickInner - 12;
  page.drawCircle({ x: cx + offsetX, y: cy + offsetY, size: emblemR, borderColor: gold, borderWidth: 1.2 });
  page.drawCircle({ x: cx + offsetX, y: cy + offsetY, size: emblemR - 2, borderColor: navy, borderWidth: 0.4 });

  const emblemGlyphCy = cy + offsetY + emblemR * 0.2;
  drawHiddenSymbol(page, cx + offsetX, emblemGlyphCy, emblemR - 8,
    params.symbolIndex, sealMonogramFont, navy);

  // ─── 6. Document identifier plaque ───
  const datePart = uid.split("-")[1] || "";
  const seqPart = uid.split("-")[3] || "";
  const dateFormatted =
    datePart.length === 8
      ? `${datePart.slice(0, 4)}-${datePart.slice(4, 6)}-${datePart.slice(6, 8)}`
      : datePart;

  const primaryId = publicCode ? publicCode : `${SEAL_PREFIX}-${seqPart}`;
  const primarySize = 11;
  const primaryWidth = sealMonogramFont.widthOfTextAtSize(primaryId, primarySize);
  const primaryY = cy + offsetY - emblemR * 0.45;
  page.drawText(primaryId, {
    x: cx + offsetX - primaryWidth / 2,
    y: primaryY,
    size: primarySize,
    font: sealMonogramFont,
    color: navy,
  });

  page.drawLine({
    start: { x: cx + offsetX - primaryWidth / 2 - 2, y: primaryY - 2.5 },
    end: { x: cx + offsetX + primaryWidth / 2 + 2, y: primaryY - 2.5 },
    thickness: 0.6,
    color: gold,
  });

  const secondary = `${dateFormatted}  ·  No. ${seqPart}`;
  const secondarySize = 6;
  const secondaryWidth = boldFont.widthOfTextAtSize(secondary, secondarySize);
  page.drawText(secondary, {
    x: cx + offsetX - secondaryWidth / 2,
    y: primaryY - 10,
    size: secondarySize,
    font: boldFont,
    color: gold,
  });
}

/**
 * Draw text along a circular arc. Same algorithm as Portal's version
 * (proportional spacing + per-glyph baseline rotation).
 */
function drawCurvedText(page, text, cx, cy, radius, centerAngle, arcSpan, fontSize, font, color, side) {
  if (text.length === 0) return;

  const totalTextWidth = font.widthOfTextAtSize(text, fontSize);
  const maxArcLength = arcSpan * radius;
  const scale = Math.min(1, maxArcLength / totalTextWidth);
  const effectiveSize = fontSize * scale;
  const actualArc = (totalTextWidth * scale) / radius;

  const charArcs = [];
  for (let i = 0; i < text.length; i++) {
    const w = font.widthOfTextAtSize(text[i], effectiveSize);
    charArcs.push(w / radius);
  }

  if (side === "top") {
    let angle = centerAngle + actualArc / 2;
    for (let i = 0; i < text.length; i++) {
      const charArc = charArcs[i];
      const placeAngle = angle - charArc / 2;
      const rotationRad = placeAngle - Math.PI / 2;
      const baselineOffset = 0;
      const effRadius = radius - baselineOffset;
      const bx = cx + Math.cos(placeAngle + charArc / 2) * effRadius;
      const by = cy + Math.sin(placeAngle + charArc / 2) * effRadius;
      page.drawText(text[i], {
        x: bx, y: by, size: effectiveSize, font, color,
        rotate: degrees((rotationRad * 180) / Math.PI),
      });
      angle -= charArc;
    }
  } else {
    let angle = centerAngle - actualArc / 2;
    for (let i = 0; i < text.length; i++) {
      const charArc = charArcs[i];
      const placeAngle = angle + charArc / 2;
      const rotationRad = placeAngle + Math.PI / 2;
      const upX = -Math.cos(placeAngle);
      const upY = -Math.sin(placeAngle);
      const bx = cx + Math.cos(placeAngle) * radius + upX * effectiveSize;
      const by = cy + Math.sin(placeAngle) * radius + upY * effectiveSize;
      page.drawText(text[i], {
        x: bx, y: by, size: effectiveSize, font, color,
        rotate: degrees((rotationRad * 180) / Math.PI),
      });
      angle += charArc;
    }
  }
}

function drawHiddenSymbol(page, cx, cy, size, symbolIndex, boldFont, color) {
  const symbol = SEAL_SYMBOLS[symbolIndex % SEAL_SYMBOLS.length];
  switch (symbol) {
    case "G_MONOGRAM": {
      const glyphSize = size * 1.15;
      const glyphWidth = boldFont.widthOfTextAtSize("G", glyphSize);
      const capHeight = glyphSize * 0.7;
      page.drawText("G", {
        x: cx - glyphWidth / 2, y: cy - capHeight / 2,
        size: glyphSize, font: boldFont, color,
      });
      return;
    }
    case "TORCH": {
      page.drawLine({ start: { x: cx, y: cy - size * 0.6 }, end: { x: cx, y: cy + size * 0.1 }, thickness: size * 0.18, color });
      page.drawCircle({ x: cx, y: cy + size * 0.35, size: size * 0.32, borderColor: color, borderWidth: size * 0.08 });
      return;
    }
    case "SCALES": {
      page.drawLine({ start: { x: cx - size * 0.55, y: cy + size * 0.1 }, end: { x: cx + size * 0.55, y: cy + size * 0.1 }, thickness: size * 0.12, color });
      page.drawLine({ start: { x: cx, y: cy + size * 0.1 }, end: { x: cx, y: cy - size * 0.5 }, thickness: size * 0.1, color });
      page.drawLine({ start: { x: cx - size * 0.7, y: cy - size * 0.05 }, end: { x: cx - size * 0.4, y: cy - size * 0.05 }, thickness: size * 0.08, color });
      page.drawLine({ start: { x: cx + size * 0.4, y: cy - size * 0.05 }, end: { x: cx + size * 0.7, y: cy - size * 0.05 }, thickness: size * 0.08, color });
      return;
    }
    case "KEY": {
      page.drawCircle({ x: cx, y: cy + size * 0.3, size: size * 0.3, borderColor: color, borderWidth: size * 0.1 });
      page.drawLine({ start: { x: cx, y: cy }, end: { x: cx, y: cy - size * 0.6 }, thickness: size * 0.14, color });
      page.drawLine({ start: { x: cx, y: cy - size * 0.5 }, end: { x: cx + size * 0.25, y: cy - size * 0.5 }, thickness: size * 0.1, color });
      page.drawLine({ start: { x: cx, y: cy - size * 0.35 }, end: { x: cx + size * 0.2, y: cy - size * 0.35 }, thickness: size * 0.1, color });
      return;
    }
    case "PILLAR": {
      page.drawLine({ start: { x: cx - size * 0.55, y: cy + size * 0.55 }, end: { x: cx + size * 0.55, y: cy + size * 0.55 }, thickness: size * 0.12, color });
      page.drawLine({ start: { x: cx - size * 0.4, y: cy + size * 0.45 }, end: { x: cx - size * 0.4, y: cy - size * 0.5 }, thickness: size * 0.12, color });
      page.drawLine({ start: { x: cx + size * 0.4, y: cy + size * 0.45 }, end: { x: cx + size * 0.4, y: cy - size * 0.5 }, thickness: size * 0.12, color });
      page.drawLine({ start: { x: cx - size * 0.65, y: cy - size * 0.55 }, end: { x: cx + size * 0.65, y: cy - size * 0.55 }, thickness: size * 0.14, color });
      return;
    }
  }
}
