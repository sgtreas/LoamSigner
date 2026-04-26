# Loam Signer

A tiny standalone signing-page service for [Loam](https://github.com/sgtreas/Loam) deployments that don't run a full Portal. Receives signature requests from Loam, emails the recipient a signing link, hosts the in-browser signing page, stamps the signed PDF with `pdf-lib`, and emails everyone the signed copy.

**~600 lines of Node + Express + SQLite + nodemailer + pdf-lib.** Deploys in ~5 minutes.

## When to use this

You want Loam's e-signature flow but you don't want to deploy and operate the full Portal (matters / clients / billing / vault / etc.). This service implements just the signature endpoints Loam needs.

If you have the Portal running, **don't** deploy this — Portal already does signing better, with a richer audit trail, multi-signer flows, and deeper integration.

## What it does

- Accepts `POST /api/signatures` from Loam (matches Portal's API shape)
- Generates a unique access token + public code per request
- Emails the recipient a signing link
- Hosts `/sign/:token` — a vanilla-JS signing page (PDF.js + canvas signature pad)
- Stamps the signed PDF with the captured signatures, dates, text values
- Emails the signed copy back to recipient + sender
- Logs an audit trail (created / sent / opened / viewed / signed)

## What it does NOT do (yet)

- Multi-signer / sequential signing
- TOTP / passwordless login (it's bearer-token auth only)
- Custom branding beyond firm name + location
- Any of the Portal's other features (matters, billing, etc.) — those endpoints return empty arrays so Loam doesn't error

## Certificate of Authenticity (NEW in v0.2)

LoamSigner ships with a 1:1 port of the Portal's seal/audit system:

- **Unique seal UID** per request: `TGLF-YYYYMMDD-DOCTYPE-NNNNN` (the prefix is configurable via `SEAL_PREFIX` env var; defaults to `TGLF` because that's the canonical implementation).
- **Document hash**: SHA-256 of the original PDF stored at create time. Used to derive deterministic seal parameters and to power tamper-evident verification.
- **Vector seal**: 6-layer composition (outer ring → security ring → guilloché → starburst → emblem → identifier plaque). Same algorithm as Portal's `seal-generator.ts`. Variation is unique per request; reproducible only with the UID + document hash.
- **Audit-trail PDF**: full signature history rendered as a Letter-size PDF, with the firm's official seal image embedded top-right of page 1. Every page footer carries the SHA-256 verification hash + a `/verify/<uid>` URL.
- **Public verify endpoints**:
  - `GET /api/verify/:uid` — JSON contract identical to Portal's. Returns validity, status, public code, hash prefix, firm.
  - `GET /verify/:uid` — human-readable page anyone can hit (no auth) to confirm a UID is in the registry.
- **Mini seal badge** stamped under every signature (image + "Digitally signed by [Name]" + timestamp), matching Portal's signed PDFs.

## Setup

### 1. Local dev

```bash
git clone <this repo>
cd loam-signer
npm install
cp .env.example .env
# fill in .env with at minimum: LOAM_API_TOKEN, PUBLIC_URL,
# FIRM_NAME, SMTP_HOST, SMTP_USER, SMTP_PASS, SMTP_FROM
npm run dev
# now listening on http://localhost:3000
```

### 2. Railway

1. Push this repo to GitHub.
2. Go to [railway.app](https://railway.app), create a new project from your GitHub repo.
3. Railway picks up `railway.json` and runs `npm install` + `npm start`.
4. In the Railway service's Variables tab, paste in everything from `.env.example` (filled in for production).
5. Set `PUBLIC_URL` to the Railway-provided domain (`https://<service>.up.railway.app`).
6. **Important — persistence**: the SQLite DB lives at `./loam-signer.db` by default. Railway's filesystem is ephemeral. Add a Volume mount in the Railway service settings, mount it at `/data`, and set `DATABASE_PATH=/data/loam-signer.db`.

### 3. Fly.io / Render / Docker / your own VPS

Standard Node app — `npm start`. Bind a persistent volume for `DATABASE_PATH`, expose port `3000`, set the env vars from `.env.example`, configure your domain to point at it. Done.

## Email setup

The service sends two kinds of email:

- **Invitation** — when Loam creates a request
- **Signed copy** — when the recipient submits

Both go via SMTP (nodemailer). You need an SMTP account. Easiest options:

- **Gmail**: Enable 2FA on your account, then [generate an App Password](https://myaccount.google.com/apppasswords). Use `smtp.gmail.com:587`, your Gmail address, and the App Password.
- **Outlook**: `smtp-mail.outlook.com:587`, your Outlook address, your password (or App Password if you've enabled 2FA).
- **Resend / SendGrid / Postmark / AWS SES**: any SMTP-compatible transactional provider works.

If SMTP isn't configured, the service still runs, but invitation emails fail and you'll see warnings in the logs. The recipient never gets a link — so SMTP is effectively required.

## Pointing Loam at it

In Loam's login screen, paste the Loam Signer URL as the **Portal URL** and the `LOAM_API_TOKEN` as the **API Token**. Loam will sign in successfully because the service exposes `/api/firm`, `/api/auth/api-tokens/current`, and `/api/auth/me`.

Once signed in, **most of Loam's screens will be empty** — there are no matters, clients, time entries, etc., because the signer doesn't store any of that. The Signatures view is the working surface.

To create a signature request: Documents → upload a PDF. Then Signatures → New request → With field editor… → pick the doc → place fields → Send. The signer takes it from there.

> **Caveat (current limitation)**: Loam's signature editor expects a Portal-stored document with a numeric `documentId` to attach the request to. The signer doesn't have a real document store; it expects the PDF inline as `documentBase64` in the create body. **Loam needs a small patch to inline the PDF when running in solo mode** — see the next section.

## Loam-side: the inline-PDF patch

Add to Loam's `LoamSession` (or a "solo mode" toggle in Settings):

```swift
// When the configured portal is a LoamSigner service (detect via
// /api/health response or a Settings toggle), the signature
// editor's `Send` button should read the PDF bytes off disk,
// base64-encode them, and include them in the body as
// `documentBase64`. The signer extracts and stores them.
```

Concretely the change is in `SignatureEditor.swift`'s `send()` function — base64-encode `pdfDocument` (the loaded PDFKit doc → data) and add it to a custom field on `SignatureCreateBody`. The portal will ignore it; the signer will use it.

If you don't make that change, the signer rejects create requests with `documentBase64 required`. (We can also make the signer accept a documentId and have Loam upload the PDF first via a `/api/documents/upload` endpoint we'd add — that path matches Portal more closely.)

## API surface (what Loam can call)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/api/firm` | public | Firm name + location for Loam's branding |
| GET | `/api/auth/api-tokens/current` | bearer | Token info |
| GET | `/api/auth/me` | bearer | Hardcoded "you" user |
| GET | `/api/signatures` | bearer | List requests |
| GET | `/api/signatures/:id` | bearer | Detail (used by history viewer) |
| POST | `/api/signatures` | bearer | Create — accepts `documentBase64` |
| POST | `/api/signatures/:id/void` | bearer | Void |
| POST | `/api/signatures/:id/resend` | bearer | Resend invitation email |
| POST | `/api/signatures/bulk-delete` | bearer | Bulk void |
| GET | `/api/signatures/:id/history` | bearer | Audit trail events |
| GET | `/api/documents/:id/download` | bearer | Original or signed PDF |
| GET | `/api/signatures/external/:token` | public | Signing-page lookup |
| GET | `/api/signatures/external/:token/document` | public | Original PDF |
| POST | `/api/signatures/external/:token/sign` | public | Submit signature |
| GET | `/api/health` | public | Service health |

All the other Loam endpoints (matters, clients, contacts, time, etc.) return `[]` so Loam's lists render empty rather than 404.

## Schema

```
sign_requests (id, access_token, public_code, document_name,
               document_blob, signed_blob, subject, custom_message,
               recipient_name, recipient_email, status, expires_at,
               created_at, signed_at)
sign_fields   (id, request_id, type, page_number, x_percent,
               y_percent, width_percent, height_percent, label,
               required, value)
sign_events   (id, request_id, event_type, occurred_at,
               ip_address, user_agent, metadata)
```

`document_blob` and `signed_blob` are stored as BLOBs in SQLite. For most firms the total DB size will stay well under a GB. If you outgrow that, point `document_blob` storage at S3-compatible object storage and migrate.

## Security notes

- The bearer token (`LOAM_API_TOKEN`) is the only thing protecting the admin API. Treat it like a password. Rotate by setting a new value and re-signing into Loam.
- The signing-page URL contains a 48-character random token. It's not bound to an IP, account, or browser — anyone with the URL can sign. Don't forward signing emails.
- The DB blob holds the original PDF in plaintext. If your threat model needs at-rest encryption, run the service on an encrypted volume.

## License

MIT — do whatever you want with it.
