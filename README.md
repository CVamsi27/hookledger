# HookLedger

Billing webhook ledger, replay proxy, and entitlement drift auditor for SaaS teams.

HookLedger sits between your billing provider (Stripe, Razorpay, LemonSqueezy, Paddle, or custom generic webhooks) and your application backend. It verifies raw-byte HMAC signatures, stores immutable webhook payloads, prevents duplicate deliveries atomically, dispatches deliveries asynchronously with retries and circuit breakers, lets you replay failed webhooks to production or localhost, and detects entitlement drift between what your payment provider says a customer paid for and what your app database grants.

## Core Capabilities (v0.2 Hardened Core)

- **Raw-Byte HMAC Verification & Zero-Downtime Secret Rotation**: Verifies `Stripe-Signature` (timestamp tolerance), `X-Razorpay-Signature`, `X-Signature` (LemonSqueezy), native `Paddle-Signature` (`ts=...;h1=...` with 300s tolerance), and `X-HookLedger-Signature` (Generic) using `node:crypto` `timingSafeEqual` before parsing JSON. Supports 24h dual-secret overlap via `POST /api/endpoints/:id/rotate-secret`.
- **Async `202 Accepted` Queue, Retry Backoff, Circuit Breaker & DLQ**: `POST /ingest/:ingestKey` persists verified canonical events, enqueues a durable `delivery_jobs` row, and returns `202 Accepted` immediately. Background `DeliveryWorker` retries failures (`15s, 60s, 5m, 15m, 1h, 6h` ±20% jitter), opens per-endpoint circuit breakers (`closed` → `open` → `half_open`) after consecutive failures, and transitions exhausted jobs to `dead_letter`.
- **Race-Free Atomic Idempotency & `1 MiB` Ingest Cap**: Enforces `1_048_576`-byte (`1 MiB`) body size limits (`413 Payload Too Large`) prior to parsing and deduplicates concurrent deliveries atomically via SQL partial unique index `uq_webhook_events_idempotency`.
- **AES-256-GCM Envelope Encryption & Masked Secrets**: Encrypts endpoint `signingSecret` and `snapshotAuthToken` using per-record 256-bit DEKs wrapped by `HOOKLEDGER_MASTER_KEY_V1` with AAD binding. `GET /api/endpoints` returns masked views (`EndpointPublicView`) only; explicit inspection uses `POST /api/endpoints/:id/reveal-secret`.
- **SSRF Egress Protection (`HOOKLEDGER_EGRESS_MODE`)**: Validates outbound targets (`targetUrl`, `snapshotUrl`, replay URLs) against private IPv4/IPv6 ranges (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96`), internal hostnames, DNS resolutions, and 3xx redirects when `HOOKLEDGER_EGRESS_MODE=strict`.
- **One-Click Replay & Localhost Debugging**: Replays stored raw payloads (preserving original provider signature headers plus `X-HookLedger-Event-Id` and `X-HookLedger-Attempt`) to the endpoint target or any localhost URL.
- **Entitlement Drift Auditor & Heal**: Compares derived provider entitlements against your app's entitlement snapshot URL (or inline JSON snapshot) to surface:
  - `paid_missing_access` (**Churn Risk** — paying user stuck on free/inactive access)
  - `canceled_retains_access` (**Revenue Leak** — canceled/unpaid user still retains paid access)
  - `plan_mismatch` (**Plan Mismatch** — active plan differs from billing provider)
  - **Replay & Heal** replays the failed latest event and re-audits to drop drift to zero.
- **Built-in Demo Sandbox**: Click **Load Realistic Billing Incident** (`POST /api/demo/seed`) to spin up a simulated SaaS webhook target (`/demo/saas/webhook` & `/demo/saas/entitlements`), ingest 5 signed Stripe events (including 1 `500` and 1 `503` transient failure), 1 bad-signature probe, and 1 duplicate delivery, then inspect and heal both drifted customers.

## Requirements

- **Node.js `>= 24`** (uses native TypeScript type-stripping and built-in `node:sqlite`)

## Quick Start

```bash
npm install
npm run dev
```

- Web UI (Vite dev server): `http://127.0.0.1:4520`
- API & Ingest Server: `http://127.0.0.1:4521` (proxied from `/api`, `/ingest`, and `/demo`)

### Production Build & Start

```bash
npm run build
npm start
```

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `4521` | HTTP API & ingest server port |
| `HOST` | `127.0.0.1` | Bind hostname (`0.0.0.0` for containers) |
| `HOOKLEDGER_DB_PATH` | `./data/hookledger.db` | SQLite database file path (`:memory:` supported) |
| `HOOKLEDGER_SERVER` | `http://127.0.0.1:4521` | Default server URL used by `src/cli.ts` |
| `HOOKLEDGER_MASTER_KEY_V1` | Deterministic dev key (non-prod) | 32-byte base64 or 64-char hex KEK for AES-256-GCM envelope encryption. **Required when `NODE_ENV=production`**. |
| `HOOKLEDGER_EGRESS_MODE` | `permissive` | Set to `strict` to enforce DNS-validated SSRF IP/hostname/redirect blocking on all outbound webhook, replay, and snapshot requests. Leave `permissive` (default) for local `/demo/saas/*` and localhost debugging. |
| `HOOKLEDGER_SYNC_INGEST` | `false` | Optional `true` flag to drain due delivery jobs inline before returning `202 Accepted`. |

## CLI Usage

Replay a stored event to its configured target or a local dev server:

```bash
node src/cli.ts replay <eventId> --to http://localhost:3000/webhooks/stripe
```

Run an entitlement drift audit for an endpoint:

```bash
node src/cli.ts drift <endpointId> --server http://127.0.0.1:4521
```

Pass `--json` to either command for machine-readable output.

## Verification

```bash
npm run typecheck
npm test
npm run build
```

## Architecture

- `src/server/db.ts` — `node:sqlite` (`DatabaseSync`, WAL mode, foreign keys) schema, `uq_webhook_events_idempotency`, `delivery_jobs` queue helpers, and secret/public-view mappers
- `src/server/crypto.ts` — AES-256-GCM envelope encryption (`v1:1:...`), KEK/DEK wrapping with AAD, and secret masking
- `src/server/egress.ts` — IPv4/IPv6 CIDR blocklist, DNS-validated `validateOutboundUrl`, and redirect-safe `safeOutboundFetch`
- `src/server/providers.ts` — HMAC signing, constant-time signature verification (including native `Paddle-Signature` and dual-secret rotation), and multi-provider normalization (`providerCreatedAt`)
- `src/server/forwarder.ts` — Raw-byte webhook forwarder, egress guard integration & delivery attempt logger
- `src/server/worker.ts` — Async `DeliveryWorker` with backoff + jitter, per-endpoint circuit breaker, and DLQ transition
- `src/server/reconciler.ts` — Chronological entitlement derivation and deterministic drift classifier
- `src/server/demo.ts` — Simulated SaaS target (`/demo/saas/*`) and 1-click incident seeder
- `src/server/app.ts` & `src/server/index.ts` — Hono HTTP API, bounded ingest, secret rotation/reveal endpoints, and server lifecycle
- `src/server/static.ts` — Canonical path-prefix traversal-safe static middleware and SPA fallback
- `migrations/001_phase1.sql` — Production PostgreSQL Phase 1 DDL (`endpoints`, `webhook_events`, `delivery_jobs`, `delivery_attempts`, `drift_audits`, `drift_items`)
- `src/cli.ts` — CLI for `replay` and `drift`
- `src/client/` — React 19 UI (Webhook Inbox with queue/DLQ inspector, Entitlement Drift, Endpoints with secret reveal/rotation & circuit badges)

## Documentation & Full Plan

The complete architecture, product, security, and go-to-market specification lives in [`docs/`](./docs/01-product-spec.md):

| Document | Scope |
| :--- | :--- |
| [docs/01-product-spec.md](./docs/01-product-spec.md) | Product specification, target personas, competitive wedge vs. Hookdeck/Svix/Stigg, end-to-end user flows, and non-goals |
| [docs/02-architecture.md](./docs/02-architecture.md) | v0.1 Starter vs. v1.0 Production architecture (`202 Accepted` queue, DLQ, WebSocket tunnel, monotonic ordering), ADRs & failure modes |
| [docs/03-data-and-api.md](./docs/03-data-and-api.md) | Exact v0.1 SQLite DDL, planned v1.0 PostgreSQL + RLS schema, full HTTP/CLI API contracts & snapshot specification |
| [docs/04-security-and-ops.md](./docs/04-security-and-ops.md) | Threat model audit, AES-256-GCM envelope encryption, SSRF egress allowlisting, deployment topologies, SLOs & runbooks |
| [docs/05-roadmap.md](./docs/05-roadmap.md) | 4-phase implementation roadmap (Phase 1 to Phase 4), exact file change plan, migrations, and verification gates |
| [docs/06-gtm-and-pricing.md](./docs/06-gtm-and-pricing.md) | Flat-rate pricing (`$0` OSS / `$12` Indie / `$29` Scale), bottom-up COGS math (>85% margin), organic distribution loops & 4-week launch plan |

### Release Progression

| Area | Shipped in v0.2 Hardened Core (Phase 1) | Planned for Phases 2–4 (v0.5 – v1.5) |
| :--- | :--- | :--- |
| **Ingest & Delivery** | `<50ms` `202 Accepted` async queue (`delivery_jobs`), backoff + jitter, circuit breaker & DLQ, `1 MiB` cap (`413`), atomic DB dedupe | Bulk filtered replay (`POST /api/events/bulk-replay`) & monthly partitions |
| **Secrets & Egress** | AES-256-GCM envelope encryption (`HOOKLEDGER_MASTER_KEY_V1`), masked `EndpointPublicView`, `reveal-secret`, 24h dual-secret `rotate-secret`, `HOOKLEDGER_EGRESS_MODE=strict` SSRF guard | Workspace RBAC auth (`hl_key_...`), PostgreSQL RLS & audit logs |
| **Providers & Sync** | Native `Paddle-Signature` (`ts=...;h1=...`) & `providerCreatedAt` extraction across all 5 providers | Monotonic `provider_created_at` ordering & direct Stripe/Razorpay/LemonSqueezy API reconciliation |
| **Localhost & Ops** | `node src/cli.ts replay <id> --to <url>` & `drift <endpointId>` | Outbound WebSocket CLI tunnel (`hookledger listen`), nightly Slack/Discord alerts & Docker Compose image |

## License

MIT © 2026 Vamsi Krishna Chandaluri
