// LoamSigner — seal asset resolver.
//
// Single source of truth for "where do I get the firm's seal PNG?"
// Both pdf-stamp.js (mini badge under signatures) and history-pdf.js
// (top-right of audit PDF) call into here. Order:
//
//   1. firm_assets table → custom upload via POST /api/admin/seal-asset
//   2. assets/seal.png (the bundled Gordon Law Firm default)
//
// Returns null if neither exists; callers fall back to a text label.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getFirmAsset } from "./db.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SEAL_PATH = path.join(__dirname, "assets", "seal.png");

export function loadSealBytes() {
  // Custom override
  const custom = getFirmAsset("seal");
  if (custom?.blob) return custom.blob;

  // Bundled fallback
  try {
    return fs.readFileSync(DEFAULT_SEAL_PATH);
  } catch {
    return null;
  }
}

export function loadSealMime() {
  const custom = getFirmAsset("seal");
  if (custom?.mime_type) return custom.mime_type;
  return "image/png";
}
