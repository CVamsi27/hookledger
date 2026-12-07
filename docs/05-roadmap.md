# 05 — Phased Implementation Plan (Phase 1 to Phase 4), File Changes & Verification Gates

> **Baseline**: **v0.1 Starter** is shipped and passing (`npm run typecheck`, `npm test`, `npm run build`). This roadmap sequences the concrete engineering work required to reach **v1.0 Production** (Phases 1–3) and **v1.5 Ecosystem Polish** (Phase 4).
>
> *Note on file references*: Existing files in the repository use clickable relative links; planned new files appear in backticks.

---

## Roadmap Dependency Overview

```mermaid
flowchart LR
    V01["v0.1 Starter (Shipped: SQLite + Sync Ingest + Drift + CLI)"] --> P1["Phase 1: Async Queue, DLQ, Unique Idempotency, Encryption & SSRF"]
    P1 --> P2["Phase 2: Multi-Tenant Auth/RLS, Monotonic Ordering & Provider API Sync"]
    P2 --> P3["Phase 3: WebSocket CLI Tunnel, Slack/Discord Alerts & Flat-Rate Billing"]
    P3 --> P4["Phase 4: Docker Self-Host Image, Snapshot SDK Helpers & Bulk Replay"]
```

| Phase | Target Release | Core Outcome | Key Verification Gate |
| :--- | :--- | :--- | :--- |
| **Phase 1** | v0.2 Hardened Core | `<50ms` async ingest, retry backoff + DLQ, atomic dedupe, AES-256-GCM secrets, SSRF protection | Concurrency dedupe test + SSRF metadata block test + worker retry/DLQ tests pass |
| **Phase 2** | v0.5 Reconciler & Multi-Tenancy | Auth + Postgres RLS, `provider_created_at` monotonic sort, Stripe/Razorpay/LemonSqueezy API reconciliation | Out-of-order Stripe race test + tenant isolation test + mocked API pagination tests pass |
| **Phase 3** | v1.0 Managed Cloud GA | `hookledger listen` WSS tunnel, nightly cron + Slack/Discord alerts, $12/$29 Stripe billing + quotas | WSS localhost round-trip test + quota soft-burst test + alert webhook test pass |
| **Phase 4** | v1.5 OSS & DX | 1-command Docker self-host, Next.js/Express snapshot recipes, bulk replay, TTL purge | Docker smoke build + bulk replay rate-limit test + retention purge test pass |

---

## Phase 1: Async Queue/Backoff/DLQ, Race-Free Unique Idempotency, Secret Encryption & SSRF Hardening

### Objectives
Eliminate synchronous ingest blocking, race conditions on duplicate events, plaintext secret exposure, and SSRF risks so HookLedger can safely handle production traffic spikes.

### Exact Files to Add / Modify

- **Modify [src/shared/types.ts](../src/shared/types.ts)**:
  - Add `"dead_letter"` to `DELIVERY_STATUSES`; add `DeliveryJobRecord`, `EndpointPublicView` (masked secrets), and `providerCreatedAt: string | null` placeholder field.
- **Modify [src/server/db.ts](../src/server/db.ts) & add `src/server/pg.ts` (storage adapter interface)**:
  - Add `delivery_jobs` table (`id`, `event_id`, `endpoint_id`, `status`, `attempt_count`, `max_attempts`, `next_run_at`, `locked_by`, `locked_at`, `last_error`, `created_at`) and `CREATE UNIQUE INDEX uq_webhook_events_idempotency ON webhook_events(endpoint_id, provider_event_id) WHERE signature_valid = 1 AND is_duplicate = 0;` in SQLite + Postgres migrations (`migrations/001_phase1.sql`).
  - Add `signing_secret_enc`, `secondary_signing_secret_enc`, `secret_rotation_expires_at`, `secret_last4`, `snapshot_auth_token_enc`, `circuit_state`, `circuit_opened_at`.
- **Add `src/server/crypto.ts`**:
  - AES-256-GCM envelope encryption/decryption using `HOOKLEDGER_MASTER_KEY_V1` + AAD binding (`endpointId:fieldName`) + secret masking formatter (`whsec_••••a91c`).
- **Add `src/server/egress.ts`**:
  - `validateOutboundUrl()` + DNS-connect IP filter blocking `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fe80::/10`, `fc00::/7`, and disabling redirects (`redirect: "manual"`) when `HOOKLEDGER_EGRESS_MODE=strict`.
- **Add `src/server/worker.ts`**:
  - Background delivery loop claiming due `delivery_jobs`, computing backoff (`15s, 60s, 5m, 15m, 1h, 6h` with `+/- 20%` jitter), opening per-endpoint circuit breaker on 10 consecutive failures, and moving exhausted jobs to `dead_letter`.
- **Modify [src/server/providers.ts](../src/server/providers.ts)**:
  - Add native `Paddle-Signature` (`ts=...;h1=...`) support alongside existing `Stripe-Signature`, `X-Razorpay-Signature`, `X-Signature`, and `X-HookLedger-Signature`.
- **Modify [src/server/app.ts](../src/server/app.ts) & [src/server/forwarder.ts](../src/server/forwarder.ts)**:
  - Enforce `1_048_576` byte (`1 MiB`) body cap (`413`) on `POST /ingest/:ingestKey`.
  - Switch `POST /ingest/:ingestKey` to atomic insert + `delivery_jobs` enqueue returning `202 Accepted` (configurable sync fallback `HOOKLEDGER_SYNC_INGEST=true` for instant demo/test compatibility or awaitable queue flush helper).
  - Mask secrets in `GET /api/endpoints` and `POST /api/endpoints` responses; add `POST /api/endpoints/:id/reveal-secret` and `POST /api/endpoints/:id/rotate-secret`.
- **Modify [src/client/App.tsx](../src/client/App.tsx)**:
  - Display `dead_letter` status pill, next scheduled retry timestamp, circuit-breaker badge, and secret-rotation UX; stop expecting raw `signingSecret` in `GET /api/endpoints`.
- **Add/Update Tests (`test/security-and-queue.test.ts`, [test/api.test.ts](../test/api.test.ts))**:
  - Test concurrent dedupe, 1 MiB body limit, SSRF blocklist, secret masking/encryption, worker backoff, and DLQ transition.

### Acceptance Criteria & Verification Gates
- `npm run typecheck && npm test && npm run build` pass with zero skipped assertions.
- 10 concurrent identical `POST /ingest/:ingestKey` requests produce 1 canonical event (`isDuplicate = false`) and 9 duplicates (`isDuplicate = true`), with exactly 1 outbound delivery attempt.
- `POST /api/endpoints` or replay targeting `http://169.254.169.254/latest/meta-data/` under `HOOKLEDGER_EGRESS_MODE=strict` fails with HTTP `400`/`403` and performs zero socket connects.
- Load check verifies `POST /ingest/:ingestKey` responds `202` in `<50ms` p95 even when downstream target intentionally sleeps `5,000ms`.

---

## Phase 2: Multi-Tenant Auth, Direct Stripe/Razorpay/LemonSqueezy Read-Only API Reconciliation & Monotonic Out-of-Order Ordering

### Objectives
Make HookLedger safe for multi-tenant teams and solve both pre-install customer backfills and out-of-order billing webhook race conditions.

### Exact Files to Add / Modify

- **Add `migrations/002_phase2_auth_and_monotonic.sql`**:
  - Create `users`, `workspaces`, `workspace_members`, `api_keys`, `audit_logs`, and PostgreSQL RLS policies (`app.current_workspace_id`).
  - Add `provider_created_at TIMESTAMPTZ` to `webhook_events` and `provider_api_key_enc` to `endpoints`; add `source_mode` to `drift_audits`.
- **Add `src/server/auth.ts`**:
  - Session cookie / Bearer API-key authentication middleware (`hl_key_...`), workspace context binding (`SET LOCAL app.current_workspace_id`), and RBAC guards (`owner`, `member`, `readonly`).
- **Modify [src/server/providers.ts](../src/server/providers.ts)**:
  - Extract canonical `providerCreatedAt` ISO timestamp from Stripe (`body.created`), Razorpay (`body.created_at`), LemonSqueezy (`data.attributes.updated_at` / `created_at`), Paddle (`occurred_at`), and Generic (`created_at` / `timestamp`).
- **Add `src/server/sync/` (`stripe.ts`, `razorpay.ts`, `lemonsqueezy.ts`, `index.ts`)**:
  - Paginated read-only API clients accepting encrypted `provider_api_key_enc` (`Stripe rk_live_...`, Razorpay read key, LemonSqueezy token) and normalizing API subscriptions into `ProviderEntitlement[]`.
- **Modify [src/server/reconciler.ts](../src/server/reconciler.ts)**:
  - Update `deriveProviderEntitlements()` to order by `COALESCE(provider_created_at, created_at) ASC, created_at ASC, id ASC`.
  - Add `mergeProviderApiAndLedger()` so direct API subscription state and newer webhook events combine deterministically, and optionally flag active paid app accounts that have no matching provider subscription.
- **Modify [src/server/app.ts](../src/server/app.ts)**:
  - Protect `/api/*` with `authMiddleware` (retaining opt-in `HOOKLEDGER_AUTH_MODE=none` for local OSS sandbox); add `PATCH /api/endpoints/:id` and `POST /api/endpoints/:id/provider-sync`.
- **Add/Update Tests (`test/auth-rls.test.ts`, `test/provider-sync.test.ts`, [test/reconciler.test.ts](../test/reconciler.test.ts))**:
  - Out-of-order Stripe test (`subscription.deleted` at `t=200` arrives before `invoice.paid` at `t=100` -> derived status remains `canceled`).
  - Mocked Stripe `rk_live_` / Razorpay / LemonSqueezy pagination merge tests.
  - Cross-workspace isolation tests asserting HTTP `404`/`403` across tenant boundaries.

### Acceptance Criteria & Verification Gates
- `deriveProviderEntitlements()` preserves newer `canceled` status when an older `invoice.paid` webhook is ingested out of order.
- Direct API reconciliation discovers a customer who subscribed prior to HookLedger installation and surfaces `paid_missing_access` or `canceled_retains_access` against `snapshotUrl`.
- Cross-tenant API calls fail cleanly under both middleware and Postgres RLS verification tests.

---

## Phase 3: WebSocket `hookledger listen` Localhost Tunnel, Slack/Discord Drift Alerts & Flat-Rate Billing

### Objectives
Deliver the full SaaS experience for Indie ($12/mo) and Scale ($29/mo) users: zero-config localhost debugging behind NAT, proactive nightly drift notifications, and flat-rate self-serve billing.

### Exact Files to Add / Modify

- **Add `migrations/003_phase3_tunnels_alerts_billing.sql`**:
  - Create `tunnel_sessions`, `alert_channels` (Slack webhook / Discord webhook / email), `workspace_usage_monthly`, and `drift_schedules`.
- **Add `src/server/tunnel.ts`**:
  - WebSocket gateway (`/ws/tunnel/:endpointId`) handling API key auth, `tunnel_sessions` heartbeats, `deliver_request` / `deliver_response` frame correlation, and 15s request timeout fallback.
- **Modify [src/cli.ts](../src/cli.ts)**:
  - Add `listen <endpointId> --to <localUrl> [--server <url>] [--api-key <key>]` subcommand maintaining persistent WSS connection with auto-reconnect and local `fetch()` forwarding of exact `rawBody` + headers.
  - Support `HOOKLEDGER_API_KEY` env var across `replay`, `drift`, and `listen`.
- **Add `src/server/scheduler.ts` & `src/server/alerts.ts`**:
  - Nightly drift audit runner per endpoint + alert dispatcher for Slack Block Kit / Discord embeds / transactional email when drift > 0 or DLQ triggers.
- **Add `src/server/billing.ts`**:
  - Stripe Checkout / Billing Portal endpoints (`POST /api/billing/checkout`, `POST /api/billing/webhook`) synchronizing `workspaces.plan_tier` (`free` / `indie` / `scale`), `monthly_event_quota` (`1k` / `50k` / `250k`), and `retention_days` (`7` / `30` / `90`), plus soft-burst grace handling.
- **Modify [src/client/App.tsx](../src/client/App.tsx)**:
  - Add connected `hookledger listen` tunnel status indicator + `"Replay via Tunnel"` button, Alert Channels settings panel, and Plan & Quota meter.
- **Add Tests (`test/tunnel.test.ts`, `test/alerts-and-billing.test.ts`, [test/cli-and-static.test.ts](../test/cli-and-static.test.ts))**:
  - End-to-end WebSocket tunnel test forwarding a stored event to an ephemeral local HTTP server via CLI `listen` protocol.
  - Quota soft-burst and Slack/Discord payload formatting tests.

### Acceptance Criteria & Verification Gates
- `hookledger listen` receives a replayed event from a simulated remote HookLedger instance, delivers exact raw bytes to `127.0.0.1:<ephemeral>`, and records a `delivery_attempts` row with `delivery_channel = 'ws_tunnel'`.
- Nightly scheduler triggers `runDriftAudit` and dispatches exactly 1 alert message per non-zero drift audit.
- Quota enforcement warns at 80%/100% and buffers valid events during 72h grace burst without returning `429`/`5xx` to Stripe.

---

## Phase 4: Self-Host Docker Image, Next.js/Express Snapshot SDK Helpers & Bulk Replay

### Objectives
Accelerate organic adoption with 1-command Docker deployment, copy-paste snapshot adapters for top SaaS stacks, batch incident recovery, and automated retention cleanup.

### Exact Files to Add / Modify

- **Add `Dockerfile`, `.dockerignore`, and `docker-compose.yml`**:
  - Multi-stage Node 24 Alpine image building Vite (`npm run build`), exposing port `4521`, mounting `/data` volume for SQLite or connecting to Postgres sidecar, with `HEALTHCHECK` against `/api/health`.
- **Add `examples/` (`nextjs-supabase-snapshot.ts`, `express-prisma-snapshot.ts`, `hono-drizzle-snapshot.ts`)**:
  - Ready-to-copy `GET /api/entitlements-snapshot` route handlers with Bearer token + optional `X-HookLedger-Signature` validation and cursor pagination.
- **Modify [src/server/app.ts](../src/server/app.ts) & `src/server/worker.ts`**:
  - Implement `POST /api/events/bulk-replay` (filtered by `endpointId`, `status`, `from`, `to`, `eventType`, capped at 500 events/batch with throttled job scheduling).
- **Add `src/server/retention.ts`**:
  - Daily partition/row cleanup respecting workspace `retention_days` (`7` / `30` / `90`) and `webhook_event_dedupe.expires_at`.
- **Modify [src/client/App.tsx](../src/client/App.tsx)**:
  - Add multi-select / filtered `"Bulk Replay Failed Events"` modal in Webhook Inbox + copyable Snapshot Helper snippet wizard on Endpoints tab.
- **Add Tests (`test/bulk-replay-and-retention.test.ts`)**:
  - Bulk replay batch throttling and expired-partition/row retention cleanup tests.

### Acceptance Criteria & Verification Gates
- `docker build -t hookledger:local . && docker compose up -d` starts healthy on `http://127.0.0.1:4521/api/health` and runs `POST /api/demo/seed` cleanly.
- Bulk replay requeues only matching `failed`/`dead_letter` events without duplicating `delivered` events and respects workspace rate limits.
- Retention job purges expired events cleanly while preserving active endpoints and audit summaries.

---

## Post-`v1.0.2` Roadmap (`v1.0.3` → `v2.0`)

With `v1.0.2` released (`src/cli.ts`, WebSocket `listen` tunnel, encrypted alert channels, bulk replay, `examples/*`, and `migrations/001`–`003`), next phases harden package distribution, scale storage to Postgres, and integrate into RevPulse.

### `v1.0.3` — Registry Distribution, Security Hygiene & Paddle Sync Parity
- Review and merge open Dependabot PR `hookledger#1` (`@hono/node-server` `1.19.19 -> 2.1.6`) and run `npm run prepublishOnly`.
- Complete public npm publication (`npx hookledger`) and tagged multi-arch container publishing via `Dockerfile` / `docker-compose.yml`.
- Add direct Paddle Billing API pagination in `hybrid` entitlement reconciliation alongside Stripe, Razorpay, and LemonSqueezy (`test/provider-sync.test.ts`).

### `v1.1.0` — Native PostgreSQL Storage Driver & Multi-Worker Scheduler
- Enable a configurable Postgres connection pool driver executing directly against `migrations/001_phase1.sql`–`003_phase3_tunnels_alerts_bulk.sql` (`FORCE ROW LEVEL SECURITY`) in addition to built-in `node:sqlite`.
- Add lease/advisory locking for scheduled nightly drift audits and staggered retry workers so horizontally scaled containers never duplicate deliveries.
- Expand copy-paste `examples/` with Hono + Drizzle and Fastify webhook/snapshot adapters.

### `v1.2.0` — RevPulse Bridge & Schema-Drift Guardrails
- Add optional signed telemetry export into [**RevPulse**](https://github.com/CVamsi27/revpulse) so webhook DLQ spikes and entitlement drift correlate alongside synthetic frontend checkout outages.
- Flag unexpected billing provider API/webhook payload schema mutations automatically (missing metadata keys, renamed subscription status enums) before silent parsing bugs occur.
- Support configurable idempotent healing webhook callbacks to fix stale app entitlements after manual or automated replays.

### `v2.0.0` — Managed Multi-Tenant Control Plane & Compliance Exports
- Team RBAC, OIDC/SSO login, PagerDuty/Opsgenie alert escalation policies, and secret-rotation reminders.
- MRR-at-risk and recovered-revenue dashboards tying each healed webhook or `canceled_retains_access` alert to saved subscription ARR.
- Cryptographically signed CSV/JSON compliance audit exports for SOC 2 billing-control evidence.
