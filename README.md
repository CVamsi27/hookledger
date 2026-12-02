# HookLedger

Billing webhook ledger, replay proxy, and entitlement drift auditor for SaaS teams.

HookLedger sits between your billing provider (Stripe, Razorpay, LemonSqueezy, Paddle, or custom generic webhooks) and your application backend. It verifies raw-byte HMAC signatures, stores immutable webhook payloads, prevents duplicate deliveries atomically, dispatches deliveries asynchronously with retries and circuit breakers, lets you replay failed webhooks to production or localhost, and detects entitlement drift between what your payment provider says a customer paid for (from both monotonic webhook ledgers and direct provider API syncs) and what your app database grants.

## Core Capabilities (v0.5 Reconciler & Multi-Tenancy)

- **Multi-Tenant Auth, Magic Links, API Keys & RBAC**: Protects control-plane routes with signed `HttpOnly; SameSite=Lax; Path=/` session cookies (`hookledger_session`, magic-link endpoints `/api/auth/request-link`, `/api/auth/verify`, `/api/auth/me`, `/api/auth/logout` with `devToken` convenience in non-production) and SHA-256 hashed Bearer API keys (`hl_key_...`, managed via `/api/api-keys`). Enforces `readonly < member < owner` RBAC, CSRF `Origin` host checks on cookie mutations, strict workspace isolation, and audit logging (`audit_logs`). Supports `HOOKLEDGER_AUTH_MODE=none` to resolve the local OSS default workspace (`ws_local_default`) as `owner`.
- **PostgreSQL Multi-Tenant DDL & Row-Level Security (`migrations/002_phase2_auth_and_monotonic.sql`)**: Defines `users`, `workspaces`, `workspace_members`, `auth_sessions`, `auth_magic_links`, `api_keys`, and `audit_logs`, plus `ENABLE ROW LEVEL SECURITY` / `FORCE ROW LEVEL SECURITY` policies keyed on `current_setting('app.current_workspace_id', true)`.
- **Monotonic Out-of-Order Ordering**: Extracts canonical `providerCreatedAt` across Stripe, Razorpay, LemonSqueezy, Paddle, and Generic payloads and reduces entitlements ordered by `COALESCE(provider_created_at, created_at) ASC, created_at ASC, rowid ASC` so late older webhooks never overwrite newer billing state.
- **Direct Read-Only Provider API Sync & Hybrid Reconciliation (`POST /api/endpoints/:id/provider-sync`)**: Attaches encrypted read-only provider API keys (`PATCH /api/endpoints/:id`) and paginates live subscriptions from Stripe (`rk_live_...`), Razorpay (`keyId:keySecret`), and LemonSqueezy, merging them monotonically with the webhook ledger (`mergeProviderApiAndLedger`) to discover pre-install subscribers and unmatched active app accounts (`sourceMode: "hybrid"`).
- **Raw-Byte HMAC Verification & Zero-Downtime Secret Rotation**: Verifies `Stripe-Signature` (timestamp tolerance), `X-Razorpay-Signature`, `X-Signature` (LemonSqueezy), native `Paddle-Signature` (`ts=...;h1=...` with 300s tolerance), and `X-HookLedger-Signature` (Generic) using `node:crypto` `timingSafeEqual` before parsing JSON. Supports 24h dual-secret overlap via `POST /api/endpoints/:id/rotate-secret`.
- **Async `202 Accepted` Queue, Retry Backoff, Circuit Breaker & DLQ**: `POST /ingest/:ingestKey` persists verified canonical events, enqueues a durable `delivery_jobs` row, and returns `202 Accepted` immediately. Background `DeliveryWorker` retries failures (`15s, 60s, 5m, 15m, 1h, 6h` ±20% jitter), opens per-endpoint circuit breakers (`closed` → `open` → `half_open`) after consecutive failures, and transitions exhausted jobs to `dead_letter`.
- **Race-Free Atomic Idempotency & `1 MiB` Ingest Cap**: Enforces `1_048_576`-byte (`1 MiB`) body size limits (`413 Payload Too Large`) prior to parsing and deduplicates concurrent deliveries atomically via SQL partial unique index `uq_webhook_events_idempotency`.
- **AES-256-GCM Envelope Encryption & Masked Secrets**: Encrypts endpoint `signingSecret`, `snapshotAuthToken`, and `providerApiKey` using per-record 256-bit DEKs wrapped by `HOOKLEDGER_MASTER_KEY_V1` with AAD binding. `GET /api/endpoints` returns masked views (`EndpointPublicView`) only; explicit inspection uses `POST /api/endpoints/:id/reveal-secret` (owner-only, audit-logged).
- **SSRF Egress Protection (`HOOKLEDGER_EGRESS_MODE`)**: Validates outbound targets (`targetUrl`, `snapshotUrl`, replay URLs) against private IPv4/IPv6 ranges (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96`), internal hostnames, DNS resolutions, and 3xx redirects when `HOOKLEDGER_EGRESS_MODE=strict`.
- **One-Click Replay & Localhost Debugging**: Replays stored raw payloads (preserving original provider signature headers plus `X-HookLedger-Event-Id` and `X-HookLedger-Attempt`) to the endpoint target or any localhost URL.
- **Entitlement Drift Auditor & Heal**: Compares derived provider entitlements against your app's entitlement snapshot URL (or inline JSON snapshot) to surface:
  - `paid_missing_access` (**Churn Risk** — paying user stuck on free/inactive access)
  - `canceled_retains_access` (**Revenue Leak** — canceled/unpaid user still retains paid access)
  - `plan_mismatch` (**Plan Mismatch** — active plan differs from billing provider)
  - **Replay & Heal** replays the failed latest event and re-audits to drop drift to zero.
- **Built-in Demo Sandbox**: Sign in to a workspace (1-click local sign-in in dev mode, or `HOOKLEDGER_AUTH_MODE=none`) and click **Load Realistic Billing Incident** (`POST /api/demo/seed`) to spin up a simulated SaaS webhook target (`/demo/saas/webhook` & `/demo/saas/entitlements`), ingest 5 signed Stripe events (including 1 `500` and 1 `503` transient failure), 1 bad-signature probe, and 1 duplicate delivery, then inspect and heal both drifted customers.

## Requirements

- **Node.js `>= 24`** (uses native TypeScript type-stripping and built-in `node:sqlite`)

## Quick Start

```bash
npm install
npm run dev
```

- Web UI (Vite dev server): `http://127.0.0.1:4520`
- API & Ingest Server: `http://127.0.0.1:4521` (proxied from `/api`, `/ingest`, and `/demo`)

In non-production (`NODE_ENV !== "production"`), open `http://127.0.0.1:4520`, enter any email on the **Workspace Sign-In** screen, and click **Complete Local Sign-In** (`devToken` auto-filled). Or set `HOOKLEDGER_AUTH_MODE=none` to bypass sign-in and run directly in `ws_local_default`.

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
| `HOOKLEDGER_API_KEY` | unset | Workspace `hl_key_...` API key read by `src/cli.ts` when `--api-key` is omitted |
| `HOOKLEDGER_AUTH_MODE` | `required` | Set to `none` to auto-resolve local OSS default workspace (`ws_local_default`) as `owner` without login |
| `HOOKLEDGER_SESSION_SECRET` | Derived from master key | Optional explicit HMAC signing secret for `hookledger_session` cookies |
| `HOOKLEDGER_MASTER_KEY_V1` | Deterministic dev key (non-prod) | 32-byte base64 or 64-char hex KEK for AES-256-GCM envelope encryption. **Required when `NODE_ENV=production`**. |
| `HOOKLEDGER_EGRESS_MODE` | `permissive` | Set to `strict` to enforce DNS-validated SSRF IP/hostname/redirect blocking on all outbound webhook, replay, and snapshot requests. Leave `permissive` (default) for local `/demo/saas/*` and localhost debugging. |
| `HOOKLEDGER_SYNC_INGEST` | `false` | Optional `true` flag to drain due delivery jobs inline before returning `202 Accepted`. |

## CLI Usage

Create a workspace API key (`hl_key_...`) in the UI (**API Keys** modal) or via `POST /api/api-keys`, then pass `--api-key` or set `HOOKLEDGER_API_KEY`:

Replay a stored event to its configured target or a local dev server:

```bash
node src/cli.ts replay <eventId> --to http://localhost:3000/webhooks/stripe --api-key hl_key_...
```

Run an entitlement drift audit for an endpoint:

```bash
HOOKLEDGER_API_KEY=hl_key_... node src/cli.ts drift <endpointId> --server http://127.0.0.1:4521
```

Pass `--json` to either command for machine-readable output.

## Verification

```bash
npm run typecheck
npm test
npm run build
```

## Architecture

- `src/server/db.ts` — `node:sqlite` (`DatabaseSync`, WAL mode, foreign keys) schema, auth/workspace/API-key/audit-log tables, `uq_webhook_events_idempotency`, `delivery_jobs`, workspace-scoped queries, and secret/public-view mappers
- `src/server/auth.ts` — Signed `hookledger_session` cookies, magic-link flow (`/api/auth/*`), SHA-256 Bearer `hl_key_...` verification, `HOOKLEDGER_AUTH_MODE`, CSRF `Origin` host checks, and `requireAuth(minRole)` RBAC guards
- `src/server/sync/` — Paginated read-only billing API clients for Stripe (`stripe.ts`), Razorpay (`razorpay.ts`), LemonSqueezy (`lemonsqueezy.ts`), and provider dispatcher (`index.ts`)
- `src/server/crypto.ts` — AES-256-GCM envelope encryption (`v1:1:...`), KEK/DEK wrapping with AAD, and secret masking
- `src/server/egress.ts` — IPv4/IPv6 CIDR blocklist, DNS-validated `validateOutboundUrl`, and redirect-safe `safeOutboundFetch`
- `src/server/providers.ts` — HMAC signing, constant-time signature verification (including native `Paddle-Signature` and dual-secret rotation), and multi-provider normalization (`providerCreatedAt`)
- `src/server/forwarder.ts` — Raw-byte webhook forwarder, egress guard integration & delivery attempt logger
- `src/server/worker.ts` — Async `DeliveryWorker` with backoff + jitter, per-endpoint circuit breaker, and DLQ transition
- `src/server/reconciler.ts` — Monotonic `COALESCE(provider_created_at, created_at)` entitlement derivation, `mergeProviderApiAndLedger`, and deterministic drift classifier (`webhook_ledger` / `provider_api` / `hybrid`)
- `src/server/demo.ts` — Simulated SaaS target (`/demo/saas/*`) and workspace-scoped 1-click incident seeder
- `src/server/app.ts` & `src/server/index.ts` — Hono HTTP API, bounded ingest, `PATCH /api/endpoints/:id`, `POST /api/endpoints/:id/provider-sync`, `/api/api-keys*`, and server lifecycle
- `src/server/static.ts` — Canonical path-prefix traversal-safe static middleware and SPA fallback
- `migrations/001_phase1.sql` & `migrations/002_phase2_auth_and_monotonic.sql` — Production PostgreSQL DDL (`endpoints`, `webhook_events`, `delivery_jobs`, `delivery_attempts`, `drift_audits`, `drift_items`, `users`, `workspaces`, `workspace_members`, `auth_sessions`, `auth_magic_links`, `api_keys`, `audit_logs`, plus RLS policies)
- `src/cli.ts` — CLI for `replay` and `drift` with `--api-key` / `HOOKLEDGER_API_KEY`
- `src/client/` — React 19 UI (Workspace Sign-In, API Keys modal, Webhook Inbox with queue/DLQ & `providerCreatedAt` inspector, Entitlement Drift with Sync Provider API & `sourceMode` pill, Endpoints with inline Edit / Attach Provider Read Key & secret reveal/rotation)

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

| Area | Shipped in v0.5 Reconciler & Multi-Tenancy (Phase 2) | Planned for Phases 3–4 (v1.0 – v1.5) |
| :--- | :--- | :--- |
| **Auth & Multi-Tenancy** | Magic-link cookies (`hookledger_session`), SHA-256 API keys (`hl_key_...`), `readonly < member < owner` RBAC, CSRF checks, `audit_logs`, Postgres RLS (`002_phase2_auth_and_monotonic.sql`), `HOOKLEDGER_AUTH_MODE=none` OSS fallback | Stripe Indie/Scale self-serve billing & monthly event quotas |
| **Providers & Sync** | Monotonic `COALESCE(provider_created_at, created_at)` ordering, direct paginated Stripe/Razorpay/LemonSqueezy API reconciliation, `mergeProviderApiAndLedger`, `PATCH /api/endpoints/:id`, `POST /api/endpoints/:id/provider-sync` | Nightly scheduled drift audits + Slack/Discord alerts |
| **Ingest, Secrets & Egress** | `<50ms` `202 Accepted` async queue (`delivery_jobs`), backoff + jitter, circuit breaker & DLQ, `1 MiB` cap (`413`), atomic DB dedupe, AES-256-GCM secrets, `HOOKLEDGER_EGRESS_MODE=strict` SSRF guard | Bulk filtered replay (`POST /api/events/bulk-replay`) & TTL retention purge |
| **Localhost & Ops** | `node src/cli.ts replay` & `drift` (`--api-key` / `HOOKLEDGER_API_KEY`) | Outbound WebSocket CLI tunnel (`hookledger listen`) & Docker Compose image |

## License

MIT © 2026 Vamsi Krishna Chandaluri
