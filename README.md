# HookLedger

[![CI](https://github.com/CVamsi27/hookledger/actions/workflows/ci.yml/badge.svg)](https://github.com/CVamsi27/hookledger/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
![Node >= 24](https://img.shields.io/badge/Node-%3E%3D24-339933.svg)

**Stop losing revenue to silent billing webhook drift.**

HookLedger (`v1.0.0`, MIT) is an open-source, self-hosted **billing webhook ledger, WebSocket localhost replay tunnel, scheduled drift auditor, and DLQ alert monitor** for **Stripe, Razorpay, LemonSqueezy, Paddle, and custom webhooks**.

![HookLedger Entitlement Drift Auditor](./docs/assets/entitlement-drift.png)

![HookLedger Webhook Inbox](./docs/assets/webhook-inbox.png)

---

## Why HookLedger?

| Capability | Stripe / Provider Dashboards | Hosted Webhook Proxies (Hookdeck / Svix) | **HookLedger (`v1.0.0` MIT)** |
| :--- | :--- | :--- | :--- |
| **Multi-provider billing ledger** (`Stripe`, `Razorpay`, `LemonSqueezy`, `Paddle`, `Generic`) | Single vendor only | Payload agnostic | **Native billing parsers + signatures** |
| **Entitlement drift audit** (`Churn Risk`, `Revenue Leak`, `Plan Mismatch`) | No | No | **Built-in (`webhook_ledger` / `provider_api` / `hybrid`)** |
| **Direct read-only Provider API sync** (`rk_live_`, Razorpay, LemonSqueezy) | N/A | No | **Paginated sync + monotonic merge** |
| **NAT-friendly WebSocket CLI tunnel (`hookledger listen`)** | Stripe-only CLI | Paid / external tunnel | **Built-in WebSocket tunnel for all providers** |
| **Scheduled drift audits & Slack/Discord/HMAC DLQ alerts** | Basic email | Webhook retry only | **Automated scheduler + multi-channel alerts** |
| **Bulk filtered replay & retention purge** | Limited | Paid tiers | **Built-in UI + API + SQLite/Postgres DDL** |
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

### Option B: Node.js (`>= 24`) Direct Run

```bash
git clone https://github.com/CVamsi27/hookledger.git
cd hookledger
npm install
npm run dev
```

- Web UI (Vite dev server): `http://127.0.0.1:4520`
- API, WebSocket Tunnel & Ingest Server: `http://127.0.0.1:4521` (proxied from `/api`, `/ingest`, and `/demo`)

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

## Core Capabilities (`v1.0.0`)

- **WebSocket Localhost Tunnel (`node src/cli.ts listen`)**: Streams stored/replayed raw webhook payloads over an authenticated RFC-6455 WebSocket (`/ws/tunnel/:endpointId`, zero extra npm dependencies) directly to your local dev server behind NAT, logging `deliveryChannel = "ws_tunnel"` in Delivery Attempt Timeline.
- **Automated Drift Scheduler & Drift/DLQ Alerts (`src/server/scheduler.ts`, `src/server/alerts.ts`)**: Runs configurable interval drift audits per endpoint (`webhook_ledger`, `provider_api`, or `hybrid`), notifies encrypted **Slack**, **Discord**, **HMAC-signed Webhooks**, or **Email** channels on drift or Dead Letter exhaustion with 5xx retries and SSRF checks.
- **Bulk Filtered Replay & Retention Maintenance (`POST /api/events/bulk-replay`, `POST /api/maintenance/purge`)**: Re-queues up to 500 filtered `failed`/`dead_letter` events with staggered scheduling while preserving `delivered`/`duplicate`/`rejected_signature` boundaries, and prunes expired events, alert logs, and closed tunnel sessions cleanly.
- **Raw-Byte HMAC Verification & Zero-Downtime Secret Rotation**: Verifies `Stripe-Signature`, `X-Razorpay-Signature`, `X-Signature` (LemonSqueezy), native `Paddle-Signature`, and `X-HookLedger-Signature` via `node:crypto` `timingSafeEqual` prior to JSON parsing, with 24h dual-secret overlap (`POST /api/endpoints/:id/rotate-secret`).
- **Async `202 Accepted` Queue, Retry Backoff, Circuit Breaker & DLQ**: `POST /ingest/:ingestKey` enforces `1 MiB` caps (`413`), atomically deduplicates via `uq_webhook_events_idempotency`, enqueues `delivery_jobs`, and returns `202` immediately.
- **Monotonic Ordering & Direct Provider API Sync**: Reduces webhook ledgers ordered by `COALESCE(provider_created_at, created_at)` and merges direct read-only Stripe/Razorpay/LemonSqueezy subscription pagination (`POST /api/endpoints/:id/provider-sync`).
- **Multi-Tenant Auth, API Keys, RBAC & Postgres RLS (`migrations/001` – `003`)**: Signed `hookledger_session` cookies, SHA-256 `hl_key_...` Bearer API keys, `readonly < member < owner` RBAC, AES-256-GCM envelope-encrypted secrets, `HOOKLEDGER_EGRESS_MODE=strict` SSRF protection, and `FORCE ROW LEVEL SECURITY` DDL.

---

### When an endpoint asks for more time

For HTTP 429 and 503 responses, the delivery worker uses the longer of local backoff and the endpoint’s [Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3) delay. It accepts whole seconds or a standard GMT date such as `Tue, 01 Dec 2026 00:01:00 GMT`. Remote delays are capped at 24 hours. Invalid or past dates fall back to local scheduling. Attempt limits still apply.

## CLI Usage

Create a workspace API key (`hl_key_...`) in the UI (**API Keys** modal) or via `POST /api/api-keys`, then run via `npx hookledger` (registered in `package.json` `bin`) or `node src/cli.ts`:

```bash
# 1. Open a localhost WebSocket tunnel for any endpoint behind NAT
HOOKLEDGER_API_KEY=hl_key_... npx hookledger listen <endpointId> --to http://localhost:3000/webhooks/stripe --server http://127.0.0.1:4521

# 2. Replay a stored raw webhook directly to localhost or its configured target
node src/cli.ts replay <eventId> --to http://localhost:3000/webhooks/stripe --api-key hl_key_...

# 3. Run an entitlement drift audit in CI or ops
HOOKLEDGER_API_KEY=hl_key_... node src/cli.ts drift <endpointId> --server http://127.0.0.1:4521 --json
```

Health checks return JSON (`ok`, `service`, `version`, `timestamp`) on both `/api/health` and `/healthz`.

---

## Environment Variables & Production Hardening

Copy [`.env.example`](./.env.example) to `.env` for local or container configuration:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` / `HOST` | `4521` / `127.0.0.1` | HTTP & WebSocket server bind port and host (`0.0.0.0` in containers) |
| `HOOKLEDGER_DB_PATH` | `./data/hookledger.db` | SQLite database file path (`:memory:` supported) |
| `HOOKLEDGER_SERVER` | `http://127.0.0.1:4521` | Default server URL used by `src/cli.ts` |
| `HOOKLEDGER_API_KEY` | unset | Workspace `hl_key_...` API key read by `src/cli.ts` |
| `HOOKLEDGER_AUTH_MODE` | `required` | Set to `none` to auto-resolve local OSS workspace (`ws_local_default`) as `owner` |
| `HOOKLEDGER_MASTER_KEY_V1` | Dev key (non-prod) | 32-byte base64 or 64-char hex KEK for AES-256-GCM encryption (**required in production**) |
| `HOOKLEDGER_SESSION_SECRET` | Derived from master key | Optional explicit HMAC signing secret for `hookledger_session` cookies |
| `HOOKLEDGER_EGRESS_MODE` | `permissive` | Set to `strict` for DNS-validated SSRF IP/hostname/redirect blocking on webhooks, snapshots, and alerts |
| `HOOKLEDGER_RETENTION_DAYS` | `30` | Default retention window (days) used by `POST /api/maintenance/purge` |
| `RESEND_API_KEY` / `HOOKLEDGER_EMAIL_FROM` | unset | Optional Resend credentials for magic sign-in & email alert channels |
| `HOOKLEDGER_APP_URL` | Request origin | Public base URL used inside emailed magic sign-in links |
| `HOOKLEDGER_SYNC_INGEST` | `false` | Set `true` to drain due delivery jobs inline before returning `202 Accepted` |

---

## Verification

```bash
npm run typecheck
npm test
npm run build
```

---

## Architecture & Docs

- `src/server/tunnel.ts` — Zero-dependency RFC-6455 WebSocket upgrade gateway (`/ws/tunnel/:endpointId`) and `ws_tunnel` delivery tracker
- `src/server/alerts.ts` & `src/server/scheduler.ts` — Multi-channel Slack/Discord/Webhook/Email alert dispatcher with retries + scheduled endpoint drift runner
- `src/server/retention.ts` — Scoped event, alert delivery, and closed tunnel retention purge helper
- `src/server/db.ts`, `auth.ts`, `crypto.ts`, `egress.ts`, `providers.ts`, `forwarder.ts`, `worker.ts`, `reconciler.ts`, `app.ts` — Core ingestion, worker, reconciler, and API server
- `src/server/sync/` — Paginated read-only billing API clients for Stripe, Razorpay, and LemonSqueezy
- `migrations/` — Production PostgreSQL + RLS migrations (`001_phase1.sql`, `002_phase2_auth_and_monotonic.sql`, `003_phase3_tunnels_alerts_bulk.sql`)
- `src/cli.ts` — CLI commands: `listen`, `replay`, and `drift`

| Document | Scope |
| :--- | :--- |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Local dev setup, Node 24 TypeScript rules, verification commands |
| [SECURITY.md](./SECURITY.md) | Vulnerability disclosure & production hardening checklist |
| [docs/01-product-spec.md](./docs/01-product-spec.md) | Product specification, target personas, competitive wedge & user flows |
| [docs/02-architecture.md](./docs/02-architecture.md) | Architecture, ADRs & failure modes |
| [docs/03-data-and-api.md](./docs/03-data-and-api.md) | SQLite & PostgreSQL + RLS schemas, HTTP/CLI API contracts |
| [docs/04-security-and-ops.md](./docs/04-security-and-ops.md) | Threat model audit, envelope encryption, SSRF egress & runbooks |
| [docs/05-roadmap.md](./docs/05-roadmap.md) | Implementation roadmap (`v0.2` -> `v1.0` -> `v1.5`) & verification gates |
| [docs/06-gtm-and-pricing.md](./docs/06-gtm-and-pricing.md) | Open-core Cloud model, COGS math & distribution loops |
| [docs/07-oss-launch-kit.md](./docs/07-oss-launch-kit.md) | Ready-to-post Show HN, Reddit, X, Dev.to, and directory launch kit |

---

## License

[MIT](./LICENSE) © 2026 Vamsi Krishna Chandaluri
