# HookLedger

[![CI](https://github.com/CVamsi27/hookledger/actions/workflows/ci.yml/badge.svg)](https://github.com/CVamsi27/hookledger/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
![Node >= 24](https://img.shields.io/badge/Node-%3E%3D24-339933.svg)

**Stop losing revenue to silent billing webhook drift.**

HookLedger is an open-source, self-hosted **billing webhook ledger, raw-byte replay proxy, and entitlement drift auditor** for **Stripe, Razorpay, LemonSqueezy, Paddle, and custom webhooks**. It stores immutable raw webhook payloads, verifies provider signatures before parsing, delivers asynchronously with retries and circuit breakers, lets you replay failed events to production or localhost, and detects when your app database falls out of sync with what customers actually paid for.

![HookLedger Entitlement Drift Auditor](./docs/assets/entitlement-drift.png)

![HookLedger Webhook Inbox](./docs/assets/webhook-inbox.png)

---

## Why HookLedger?

| Capability | Stripe / Provider Dashboards | Hosted Webhook Proxies (Hookdeck / Svix) | **HookLedger (`MIT` OSS)** |
| :--- | :--- | :--- | :--- |
| **Multi-provider billing ledger** (`Stripe`, `Razorpay`, `LemonSqueezy`, `Paddle`, `Generic`) | Single vendor only | Payload agnostic | **Native billing parsers + signatures** |
| **Entitlement drift audit** (`Churn Risk`, `Revenue Leak`, `Plan Mismatch`) | No | No | **Built-in (`webhook_ledger` / `provider_api` / `hybrid`)** |
| **Direct read-only Provider API sync** (`rk_live_`, Razorpay, LemonSqueezy) | N/A | No | **Paginated sync + monotonic merge** |
| **Out-of-order monotonic state ordering** | No | Delivery order only | **`COALESCE(provider_created_at, created_at)`** |
| **One-click Replay & Heal** (prod or localhost) | Basic resend | Resend (no entitlement re-audit) | **Raw-byte replay + auto re-audit** |
| **Self-hosted with zero external DB / Redis** | No (closed cloud) | SaaS / heavy cluster | **Single Docker container (`node:sqlite` WAL)** |

---

## Try It in 15 Seconds

HookLedger runs locally with **zero external databases, Redis instances, or billing keys** required.

### Option A: Docker Compose (Recommended for Self-Hosting)

```bash
git clone https://github.com/CVamsi27/hookledger.git
cd hookledger
docker compose up -d
```

Open **`http://127.0.0.1:4521`** and click **Load Realistic Billing Incident** to inspect transient `503` failures, rejected signatures, duplicate deliveries, a **Churn Risk** (`paid_missing_access`), a **Revenue Leak** (`canceled_retains_access`), and one-click **Replay & Heal**.

> `docker-compose.yml` defaults to `HOOKLEDGER_AUTH_MODE=none` for frictionless single-user local exploration. See [Production Hardening](#production-hardening) before exposing on a public domain.

### Option B: Node.js (`>= 24`) Direct Run

```bash
git clone https://github.com/CVamsi27/hookledger.git
cd hookledger
npm install
npm run dev
```

- Web UI (Vite dev server): `http://127.0.0.1:4520`
- API & Ingest Server: `http://127.0.0.1:4521` (proxied from `/api`, `/ingest`, and `/demo`)

In non-production (`NODE_ENV !== "production"`), enter any email on **Workspace Sign-In** and click **Complete Local Sign-In** (`devToken` auto-filled), or start with `HOOKLEDGER_AUTH_MODE=none npm run dev` to enter `ws_local_default` directly.

### Production Build & Start

```bash
npm run build
npm start
```

---

## Connect Your App in 5 Minutes

Drop one read-only `/api/entitlements-snapshot` handler into your backend so HookLedger can diff live billing state against your app database:

| Stack | Recipe |
| :--- | :--- |
| **Next.js App Router + Supabase + Stripe** | [`examples/nextjs-supabase-stripe/route.ts`](./examples/nextjs-supabase-stripe/route.ts) |
| **Express + Prisma + Razorpay** | [`examples/express-prisma-razorpay/entitlements-snapshot.ts`](./examples/express-prisma-razorpay/entitlements-snapshot.ts) |
| **LemonSqueezy (Hono / Workers / Web Fetch)** | [`examples/lemonsqueezy-snapshot/handler.ts`](./examples/lemonsqueezy-snapshot/handler.ts) |
| **Snapshot Contract & `curl` Test Guide** | [`examples/README.md`](./examples/README.md) |

---

## Core Capabilities (`v0.5 Reconciler & Multi-Tenancy`)

- **Raw-Byte HMAC Verification & Zero-Downtime Secret Rotation**: Verifies `Stripe-Signature` (timestamp tolerance), `X-Razorpay-Signature`, `X-Signature` (LemonSqueezy), native `Paddle-Signature` (`ts=...;h1=...` with 300s tolerance), and `X-HookLedger-Signature` (Generic) using `node:crypto` `timingSafeEqual` before parsing JSON. Supports 24h dual-secret overlap via `POST /api/endpoints/:id/rotate-secret`.
- **Race-Free Atomic Idempotency & `1 MiB` Ingest Cap**: Enforces `1_048_576`-byte (`1 MiB`) body size limits (`413 Payload Too Large`) prior to parsing and deduplicates concurrent deliveries atomically via SQL partial unique index `uq_webhook_events_idempotency`.
- **Async `202 Accepted` Queue, Retry Backoff, Circuit Breaker & DLQ**: `POST /ingest/:ingestKey` persists verified canonical events, enqueues a durable `delivery_jobs` row, and returns `202 Accepted` immediately. Background `DeliveryWorker` retries failures (`15s, 60s, 5m, 15m, 1h, 6h` ±20% jitter), opens per-endpoint circuit breakers (`closed` → `open` → `half_open`) after consecutive failures, and transitions exhausted jobs to `dead_letter`.
- **Monotonic Out-of-Order Ordering**: Extracts canonical `providerCreatedAt` across Stripe, Razorpay, LemonSqueezy, Paddle, and Generic payloads and reduces entitlements ordered by `COALESCE(provider_created_at, created_at) ASC, created_at ASC, rowid ASC` so late older webhooks never overwrite newer billing state.
- **Direct Read-Only Provider API Sync & Hybrid Reconciliation (`POST /api/endpoints/:id/provider-sync`)**: Attaches encrypted read-only provider API keys (`PATCH /api/endpoints/:id`) and paginates live subscriptions from Stripe (`rk_live_...`), Razorpay (`keyId:keySecret`), and LemonSqueezy, merging them monotonically with the webhook ledger (`mergeProviderApiAndLedger`) to uncover pre-install subscribers and unmatched active app accounts (`sourceMode: "hybrid"`).
- **Multi-Tenant Auth, Magic Links, API Keys & RBAC**: Protects control-plane routes with signed `HttpOnly; SameSite=Lax; Path=/` session cookies (`hookledger_session`, magic-link endpoints `/api/auth/*`) and SHA-256 hashed Bearer API keys (`hl_key_...`, managed via `/api/api-keys`). Enforces `readonly < member < owner` RBAC, CSRF `Origin` checks, strict workspace isolation, and audit logging (`audit_logs`).
- **AES-256-GCM Envelope Encryption & SSRF Protection**: Encrypts `signingSecret`, `snapshotAuthToken`, and `providerApiKey` using per-record 256-bit DEKs wrapped by `HOOKLEDGER_MASTER_KEY_V1` with AAD binding. When `HOOKLEDGER_EGRESS_MODE=strict`, blocks private IPv4/IPv6 ranges, DNS rebinding, and unsafe 3xx redirects.
- **PostgreSQL Multi-Tenant DDL & Row-Level Security (`migrations/`)**: `migrations/001_phase1.sql` and `migrations/002_phase2_auth_and_monotonic.sql` define multi-tenant tables and `ENABLE/FORCE ROW LEVEL SECURITY` policies keyed on `current_setting('app.current_workspace_id', true)`.

---

## CLI Usage

Create a workspace API key (`hl_key_...`) in the UI (**API Keys** modal) or via `POST /api/api-keys`, then pass `--api-key` or set `HOOKLEDGER_API_KEY`:

```bash
# Replay a stored raw webhook to localhost or its configured target
node src/cli.ts replay <eventId> --to http://localhost:3000/webhooks/stripe --api-key hl_key_...

# Run an entitlement drift audit in CI or ops
HOOKLEDGER_API_KEY=hl_key_... node src/cli.ts drift <endpointId> --server http://127.0.0.1:4521 --json
```

---

## Environment Variables & Production Hardening

Copy [`.env.example`](./.env.example) to `.env` for local or container configuration:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `4521` | HTTP API & ingest server port |
| `HOST` | `127.0.0.1` | Bind hostname (`0.0.0.0` for containers) |
| `HOOKLEDGER_DB_PATH` | `./data/hookledger.db` | SQLite database file path (`:memory:` supported) |
| `HOOKLEDGER_SERVER` | `http://127.0.0.1:4521` | Default server URL used by `src/cli.ts` |
| `HOOKLEDGER_API_KEY` | unset | Workspace `hl_key_...` API key read by `src/cli.ts` |
| `HOOKLEDGER_AUTH_MODE` | `required` | Set to `none` to auto-resolve local OSS default workspace (`ws_local_default`) as `owner` without login |
| `HOOKLEDGER_SESSION_SECRET` | Derived from master key | Optional explicit HMAC signing secret for `hookledger_session` cookies |
| `HOOKLEDGER_MASTER_KEY_V1` | Deterministic dev key (non-prod) | 32-byte base64 or 64-char hex KEK for AES-256-GCM envelope encryption. **Required when `NODE_ENV=production`**. |
| `HOOKLEDGER_EGRESS_MODE` | `permissive` | Set to `strict` to enforce DNS-validated SSRF IP/hostname/redirect blocking on all outbound requests. |
| `HOOKLEDGER_SYNC_INGEST` | `false` | Set `true` to drain due delivery jobs inline before returning `202 Accepted`. |

### Production Hardening

Before exposing HookLedger to untrusted networks or multiple users (see [`SECURITY.md`](./SECURITY.md)):
1. Set `NODE_ENV=production` (disables `devToken` convenience logins and requires `HOOKLEDGER_MASTER_KEY_V1`).
2. Generate `HOOKLEDGER_MASTER_KEY_V1="$(openssl rand -hex 32)"` and `HOOKLEDGER_SESSION_SECRET="$(openssl rand -hex 32)"`.
3. Set `HOOKLEDGER_AUTH_MODE=required` and `HOOKLEDGER_EGRESS_MODE=strict`.
4. Terminate HTTPS in front of port `4521`.

---

## Verification

```bash
npm run typecheck
npm test
npm run build
```

---

## Architecture & Docs

- `src/server/db.ts` — `node:sqlite` (`DatabaseSync`, WAL mode, foreign keys) schema, auth/workspace/API-key/audit-log tables, `uq_webhook_events_idempotency`, `delivery_jobs`, workspace-scoped queries
- `src/server/auth.ts` — Signed `hookledger_session` cookies, magic-link flow (`/api/auth/*`), SHA-256 Bearer `hl_key_...` verification, `HOOKLEDGER_AUTH_MODE`, CSRF `Origin` checks, RBAC guards
- `src/server/sync/` — Paginated read-only billing API clients for Stripe (`stripe.ts`), Razorpay (`razorpay.ts`), LemonSqueezy (`lemonsqueezy.ts`), and provider dispatcher (`index.ts`)
- `src/server/crypto.ts` — AES-256-GCM envelope encryption (`v1:1:...`), KEK/DEK wrapping with AAD, and secret masking
- `src/server/egress.ts` — IPv4/IPv6 CIDR blocklist, DNS-validated `validateOutboundUrl`, and redirect-safe `safeOutboundFetch`
- `src/server/providers.ts` — HMAC signing, constant-time signature verification (including native `Paddle-Signature` and dual-secret rotation), and multi-provider normalization (`providerCreatedAt`)
- `src/server/forwarder.ts` & `src/server/worker.ts` — Raw-byte webhook forwarder, async `DeliveryWorker` with backoff + jitter, per-endpoint circuit breaker, and DLQ transition
- `src/server/reconciler.ts` — Monotonic `COALESCE(provider_created_at, created_at)` entitlement derivation, `mergeProviderApiAndLedger`, and drift classifier (`webhook_ledger` / `provider_api` / `hybrid`)
- `src/server/app.ts` & `src/cli.ts` — Hono HTTP API, bounded ingest, CLI commands (`replay`, `drift`), and traversal-safe static middleware
- `migrations/` — Production PostgreSQL + RLS migrations (`001_phase1.sql`, `002_phase2_auth_and_monotonic.sql`)

| Document | Scope |
| :--- | :--- |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Local dev setup, Node 24 TypeScript rules, verification commands |
| [SECURITY.md](./SECURITY.md) | Vulnerability disclosure & production hardening checklist |
| [docs/01-product-spec.md](./docs/01-product-spec.md) | Product specification, target personas, competitive wedge & user flows |
| [docs/02-architecture.md](./docs/02-architecture.md) | Starter vs. Production architecture, ADRs & failure modes |
| [docs/03-data-and-api.md](./docs/03-data-and-api.md) | SQLite & PostgreSQL + RLS schemas, full HTTP/CLI API contracts |
| [docs/04-security-and-ops.md](./docs/04-security-and-ops.md) | Threat model audit, envelope encryption, SSRF egress, deployment & SLOs |
| [docs/05-roadmap.md](./docs/05-roadmap.md) | 4-phase roadmap & verification gates |
| [docs/06-gtm-and-pricing.md](./docs/06-gtm-and-pricing.md) | Open-core Cloud tiers, COGS unit economics & organic distribution |
| [docs/07-oss-launch-kit.md](./docs/07-oss-launch-kit.md) | Ready-to-post Show HN, Reddit, X, Dev.to, and directory launch kit |

---

## License

[MIT](./LICENSE) © 2026 Vamsi Krishna Chandaluri
