# HookLedger

Billing webhook ledger, replay proxy, and entitlement drift auditor for SaaS teams.

HookLedger sits between your billing provider (Stripe, Razorpay, LemonSqueezy, Paddle, or custom generic webhooks) and your application backend. It verifies raw-byte HMAC signatures, stores immutable webhook payloads, prevents duplicate deliveries, lets you replay failed webhooks to production or localhost, and detects entitlement drift between what your payment provider says a customer paid for and what your app database grants.

## Core Capabilities

- **Raw-Byte HMAC Verification**: Verifies `Stripe-Signature` (with configurable timestamp tolerance), `X-Razorpay-Signature`, `X-Signature` (LemonSqueezy), and `X-HookLedger-Signature` (Paddle / Generic) using `node:crypto` `timingSafeEqual` before parsing JSON.
- **Immutable Ledger & Duplicate Idempotency**: Captures exact raw bytes and headers in SQLite (`node:sqlite` WAL mode), rejects tampered signatures (`rejected_signature`), and skips duplicate `provider_event_id` deliveries (`duplicate`).
- **One-Click Replay & Localhost Debugging**: Replays stored raw payloads (preserving original provider signature headers plus `X-HookLedger-Event-Id` and `X-HookLedger-Attempt`) to the endpoint target or any localhost URL.
- **Entitlement Drift Auditor & Heal**: Compares chronologically derived provider entitlements against your app's entitlement snapshot URL (or inline JSON snapshot) to surface:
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

- `src/server/db.ts` — `node:sqlite` (`DatabaseSync`, WAL mode, foreign keys) schema and query helpers
- `src/server/providers.ts` — HMAC signing, constant-time signature verification, and multi-provider payload normalization
- `src/server/forwarder.ts` — Raw-byte webhook forwarder & delivery attempt logger
- `src/server/reconciler.ts` — Chronological entitlement derivation and deterministic drift classifier
- `src/server/demo.ts` — Simulated SaaS target (`/demo/saas/*`) and 1-click incident seeder
- `src/server/app.ts` & `src/server/index.ts` — Hono HTTP API and server entrypoint
- `src/server/static.ts` — Canonical path-prefix traversal-safe static middleware and SPA fallback
- `src/cli.ts` — CLI for `replay` and `drift`
- `src/client/` — React 19 UI (Webhook Inbox, Entitlement Drift, Endpoints)

## Documentation & Full Plan

The complete architecture, product, security, and go-to-market specification lives in [`docs/`](./docs/01-product-spec.md):

| Document | Scope |
| :--- | :--- |
| [docs/01-product-spec.md](./docs/01-product-spec.md) | Product specification, target personas, competitive wedge vs. Hookdeck/Svix/Stigg, end-to-end user flows, and non-goals |
| [docs/02-architecture.md](./docs/02-architecture.md) | v0.1 Starter vs. v1.0 Production architecture (`202 Accepted` queue, DLQ, WebSocket tunnel, monotonic ordering), ADRs & failure modes |
| [docs/03-data-and-api.md](./docs/03-data-and-api.md) | Exact v0.1 SQLite DDL, planned v1.0 PostgreSQL + RLS schema, full HTTP/CLI API contracts & snapshot specification |
| [docs/04-security-and-ops.md](./docs/04-security-and-ops.md) | Threat model audit of v0.1 gaps, AES-256-GCM envelope encryption, SSRF egress allowlisting, deployment topologies, SLOs & runbooks |
| [docs/05-roadmap.md](./docs/05-roadmap.md) | 4-phase implementation roadmap (Phase 1 to Phase 4), exact file change plan, migrations, and verification gates |
| [docs/06-gtm-and-pricing.md](./docs/06-gtm-and-pricing.md) | Flat-rate pricing (`$0` OSS / `$12` Indie / `$29` Scale), bottom-up COGS math (>85% margin), organic distribution loops & 4-week launch plan |

### v0.1 Starter vs. v1.0 Production Progression

| Area | Shipped in v0.1 Starter | Planned for v1.0 Production |
| :--- | :--- | :--- |
| **Ingest & Delivery** | Synchronous `POST /ingest/:ingestKey` -> inline `forwardEvent` (`10s` timeout) | `<50ms` `202 Accepted` async queue (`delivery_jobs`), backoff + jitter, circuit breaker & DLQ |
| **Storage & Isolation** | Local SQLite WAL (`HOOKLEDGER_DB_PATH`), single-user OSS mode | Monthly-partitioned PostgreSQL + workspace auth + Row-Level Security (RLS) |
| **Secrets & Egress** | Plaintext SQLite secrets; `http://`/`https://` URL check | AES-256-GCM envelope encryption, masked APIs, dual-secret rotation, DNS-validated SSRF allowlist |
| **Localhost Replay** | `node src/cli.ts replay <id> --to <url>` (direct server HTTP) | Outbound WebSocket CLI tunnel (`hookledger listen`) + bulk filtered replay |
| **Drift Reconciliation** | Manual UI/CLI audit from webhook order (`created_at ASC`) | Monotonic `provider_created_at` ordering + direct Stripe `rk_live_`/Razorpay/LemonSqueezy API sync + nightly Slack/Discord alerts |

## License

MIT © 2026 Vamsi Krishna Chandaluri
