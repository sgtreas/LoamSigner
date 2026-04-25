// LoamSigner — entry point.
//
// Express + the routes module + a static signing page.
// JSON body limit bumped to 25mb to accommodate inline PDFs +
// base64 signature images.

import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { router } from "./routes.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const app = express();

app.use(express.json({ limit: "25mb" }));
app.set("trust proxy", true);  // Railway / Fly / Render put us behind a proxy

// API routes
app.use(router);

// Static signing page lives at /sign/:token (public). The HTML
// reads its own URL to extract the token, then talks to the
// /api/signatures/external/:token endpoints.
app.get("/sign/:token", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "sign.html"));
});

// Static assets (just sign.html for now)
app.use(express.static(path.join(__dirname, "public")));

// Root → tiny landing page so people who land on the bare URL
// know they reached the right thing.
app.get("/", (_req, res) => {
  const firm = process.env.FIRM_NAME || "Loam Signer";
  res.type("html").send(`<!doctype html><html><body style="font-family:sans-serif;padding:40px;max-width:600px;margin:0 auto;color:#334155;">
    <h1 style="font-family:Georgia,serif;color:#0f172a;">${firm}</h1>
    <p>This is a Loam Signer service. If you've been sent a signing link, open it directly — that's where the signing happens.</p>
    <p style="color:#94a3b8;font-size:11px;margin-top:32px;">Powered by Loam Signer · v0.1.0</p>
  </body></html>`);
});

const PORT = Number(process.env.PORT || 3000);
app.listen(PORT, () => {
  console.log(`[loam-signer] listening on http://localhost:${PORT}`);
  if (!process.env.LOAM_API_TOKEN) {
    console.warn("[loam-signer] WARN: LOAM_API_TOKEN is not set — Loam will get 401s.");
  }
  if (!process.env.SMTP_HOST) {
    console.warn("[loam-signer] WARN: SMTP_HOST is not set — invitation emails will fail.");
  }
});
