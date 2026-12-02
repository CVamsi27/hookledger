# 02 — System Architecture (v0.1 Current vs. v1.0 Production), ADRs & Failure Modes

> **Scope**: Documents the **Shipped v0.1 Starter** runtime implemented in `/src/`, contrasts it with the **Planned v1.0 Production** distributed architecture, records core Architecture Decision Records (ADRs), and specifies degradation behavior under failure.

---

## 1. v0.1 Starter Architecture (Shipped)

The v0.1 starter is a single-process Node.js `>= 24` TypeScript service (executed directly via native Node type-stripping, zero runtime build step for server code) paired with a React 19 + Vite 6 single-page application.

### Runtime Topology (v0.1)

```mermaid
flowchart LR
    Providers["Billing Providers (Stripe / Razorpay / LemonSqueezy / Paddle / Generic)"] -->|"POST /ingest/:ingestKey"| Hono["Hono HTTP Server (127.0.0.1:4521)"]
    Browser["React 19 Web UI (Vite 127.0.0.1:4520)"] -->|"/api/* proxy"| Hono
    CLI["CLI (node src/cli.ts replay / drift)"] -->|"HTTP JSON"| Hono

    subgraph Server["src/server/ (Single Node.js Process)"]
        Hono --> ProvidersMod["providers.ts (HMAC Verify + Normalize)"]
        Hono --> Forwarder["forwarder.ts (Inline HTTP POST + Attempt Log)"]
        Hono --> Reconciler["reconciler.ts (Webhook Entitlements + Drift Diff)"]
        Hono --> Demo["demo.ts (/demo/saas/webhook & /entitlements)"]
        Hono --> Static["static.ts (dist/client SPA + traversal guard)"]
        ProvidersMod --> DB["db.ts (node:sqlite DatabaseSync WAL)"]
        Forwarder --> DB
        Reconciler --> DB
    end

    Forwarder -->|"POST rawBody + original HMAC + X-HookLedger-Event-Id"| TargetApp["Customer Target Webhook URL"]
    Reconciler -->|"GET snapshotUrl (Bearer token)"| SnapshotApp["Customer Entitlement Snapshot URL"]
```

### v0.1 Request Lifecycle Walkthrough

1. **Startup ([src/server/index.ts](../src/server/index.ts) & [scripts/dev.mjs](../scripts/dev.mjs))**:
   - `npm run dev` spawns `node --watch src/server/index.ts` on `HOST=127.0.0.1` / `PORT=4521` and Vite on `127.0.0.1:4520` (proxying `/api`, `/ingest`, and `/demo` per [vite.config.ts](../vite.config.ts)).
   - `createDatabase()` in [src/server/db.ts](../src/server/db.ts) opens `HOOKLEDGER_DB_PATH` (default `./data/hookledger.db`), activates `PRAGMA journal_mode = WAL;` and `PRAGMA foreign_keys = ON;`, and executes `SCHEMA_SQL`.
2. **Synchronous Ingest (`POST /ingest/:ingestKey` in [src/server/app.ts](../src/server/app.ts))**:
   - Looks up `endpoint` by `ingest_key`.
   - Reads exact unparsed UTF-8 body via `await c.req.text()` and lowercases request headers.
   - Calls `verifySignature(endpoint.provider, rawBody, headers, endpoint.signingSecret)` using `node:crypto` `timingSafeEqual`.
   - Parses JSON (`400 Invalid JSON payload` if signature was valid but JSON is malformed).
   - Normalizes billing fields via `normalizeBillingEvent()`.
   - Runs a `SELECT id FROM webhook_events WHERE endpoint_id = ? AND provider_event_id = ? AND signature_valid = 1 AND is_duplicate = 0 LIMIT 1` check to set `isDuplicate`.
   - Inserts into `webhook_events` with `delivery_status` = `rejected_signature`, `duplicate`, or `pending`.
   - On `rejected_signature`, returns `401`; on `duplicate`, returns `200 { ok: true, duplicate: true, duplicateOfEventId }`; otherwise **synchronously awaits** `forwardEvent(db, insertedEvent, { targetUrl: endpoint.targetUrl, triggerSource: "initial" })` before returning HTTP `200`.
3. **Synchronous Forwarding ([src/server/forwarder.ts](../src/server/forwarder.ts))**:
   - Strips hop-by-hop headers (`host`, `content-length`, `connection`, `keep-alive`, `transfer-encoding`, `accept-encoding`, `te`, `trailer`, `upgrade`) and any inbound `x-hookledger-*` headers.
   - Preserves original provider signature headers, injects `X-HookLedger-Event-Id` and `X-HookLedger-Attempt`, and executes `fetch(targetUrl, { method: "POST", body: event.rawBody, signal: AbortSignal.timeout(10_000) })`.
   - Logs a row in `delivery_attempts` (truncating `responseBody` at 4,000 chars) and updates `webhook_events.delivery_status` to `delivered` or `failed`.
4. **Webhook-Derived Entitlements & Drift ([src/server/reconciler.ts](../src/server/reconciler.ts))**:
   - `deriveProviderEntitlements()` reads `webhook_events` ordered by `created_at ASC, rowid ASC` (ingest time), filtering `signature_valid = 1 AND is_duplicate = 0 AND customer_id IS NOT NULL`.
   - `computeEntitlementDrift()` diffs derived provider state against `snapshotUrl` (or inline `appSnapshot`).

### Why v0.1 Must Evolve for Production Multi-Tenant Scale

| v0.1 Limitation | Production Impact | v1.0 Architectural Fix |
| :--- | :--- | :--- |
| Synchronous `await forwardEvent()` inside `POST /ingest/:ingestKey` | Slow customer webhook endpoints (e.g., 8s cold start) make Stripe/Razorpay time out and treat ingest as failed, triggering provider retry storms | Decouple ingest from delivery: commit DB + enqueue `delivery_jobs` atomically and return `202 Accepted` in `<50ms` p95 |
| No automatic retries or DLQ | Transient `500`/`503` requires manual UI or CLI replay | Background worker pool with exponential backoff, jitter, per-target circuit breaker, and `dead_letter` state |
| Application-level `SELECT` before `INSERT` dedupe | Concurrent identical deliveries from a provider can both pass `SELECT` before either commits `INSERT`, causing double-forwarding | Atomic database-enforced uniqueness (`webhook_event_dedupe` / partial unique constraint) with `ON CONFLICT DO NOTHING` |
| `ORDER BY created_at ASC, rowid ASC` | Out-of-order Stripe events or late retries overwrite newer subscription state with stale data | Extract `provider_created_at` and use monotonic ordering + Direct Provider API sync |
| Direct server `fetch()` to `targetUrl` / `snapshotUrl` | Cannot reach `localhost` behind NAT from hosted SaaS; lacks SSRF IP filtering | Outbound-only WebSocket tunnel (`hookledger listen`) + DNS-checked egress allowlist |

---

## 2. v1.0 Target Production Architecture (Planned)

```mermaid
flowchart TD
    Providers["Billing Providers"] -->|"HTTPS POST /ingest/:ingestKey"| Edge["Edge Proxy / TLS / Rate Limiter (1 MiB Cap)"]
    Edge --> IngestSvc["Ingest API Nodes (Hono, Stateless)"]

    IngestSvc -->|"1 Txn: Insert Event + Dedupe + Enqueue Job"| PG[("PostgreSQL Primary (Partitioned Events + RLS)")]
    IngestSvc -.->|"202 Accepted (<50ms p95)"| Providers

    subgraph AsyncDelivery["Background Delivery & Tunnel Plane"]
        WorkerPool["Delivery Workers (SKIP LOCKED Claim + Backoff + Circuit Breaker)"]
        PG <-->|"Claim / Complete / Retry / DLQ"| WorkerPool
        WorkerPool -->|"Public HTTPS (SSRF-Safe Egress Proxy)"| ProdTarget["Customer Production Webhook"]
        WorkerPool -->|"Active Tunnel Frame"| WSRelay["WebSocket Tunnel Gateway (/ws/tunnel/:endpointId)"]
        WSRelay <-->|"Outbound WSS"| DevCLI["hookledger listen CLI"]
        DevCLI -->|"Local HTTP POST"| DevApp["Localhost Dev Server"]
    end

    subgraph ReconcilePlane["Entitlement Sync & Alerting Plane"]
        Cron["Nightly Drift Scheduler & Sync Workers"]
        Cron -->|"Read-Only API (Stripe rk_live_ / Razorpay / LemonSqueezy)"| ProviderAPIs["Provider REST APIs"]
        Cron -->|"GET /api/entitlements-snapshot"| ProdSnapshot["Customer Snapshot API"]
        Cron <-->|"Monotonic State + Drift Audit Write"| PG
        Cron -->|"Non-Zero Drift"| Alerts["Slack / Discord / Email Notifier"]
    end

    Dashboard["Web UI & Management API (Auth + RBAC + Masked Secrets)"] <--> PG
```

### Key Subsystems in v1.0

1. **Fast Durable Async Ingest (`<50ms` p95)**:
   - Verifies raw-byte HMAC against primary `signing_secret_enc` and, during an active rotation window, `secondary_signing_secret_enc`.
   - Enforces `1 MiB` (`1_048_576` bytes) max body size and per-endpoint rate limits.
   - Executes one ACID transaction: inserts into `webhook_events` (deduped atomically), inserts a `delivery_jobs` row (`status = 'queued'`, `next_run_at = now()`), and immediately returns `202 Accepted`.
2. **Background Worker Pool, Exponential Backoff & Circuit Breaker**:
   - Workers poll `delivery_jobs` using `FOR UPDATE SKIP LOCKED` (`status = 'queued' AND next_run_at <= now()`).
   - **Retry Schedule**: 6 attempts across ~7.25 hours (`15s`, `60s`, `5m`, `15m`, `1h`, `6h`) with `+/- 20%` full jitter before transitioning to `dead_letter` (DLQ).
   - **Per-Target Circuit Breaker**: Tracks rolling 60s error rate per `endpoint_id`. If `>= 10` consecutive `5xx`/timeouts occur, the circuit moves to `open` for `30s` (queued jobs defer `next_run_at` without hammering the downed app), then enters `half_open` allowing 1 probe attempt; `2xx` closes the circuit and resumes normal draining.
3. **Monotonic Ordering & Direct Provider API Sync**:
   - Extracts `provider_created_at` from each provider's canonical timestamp field (e.g., Stripe `body.created` epoch seconds, Razorpay `body.created_at`, Paddle `body.occurred_at`, LemonSqueezy `meta` / `attributes.updated_at`).
   - Direct read-only API pulls (`Stripe rk_live_`, Razorpay, LemonSqueezy) fetch authoritative current subscription state and merge with ledger events newer than the API snapshot timestamp.
4. **Hosted-to-Localhost WebSocket Relay (`hookledger listen`)**:
   - Bridges hosted cloud events and replays to a developer's local port without exposing local ports to the internet.

```mermaid
sequenceDiagram
    autonumber
    participant CLI as "hookledger listen CLI"
    participant WS as "WS Tunnel Gateway (/ws/tunnel/:endpointId)"
    participant DB as "Postgres (tunnel_sessions)"
    participant Worker as "Worker / Replay API"
    participant Local as "localhost:3000/webhooks/stripe"

    CLI->>WS: "WSS Connect + Bearer API Key + localTargetUrl"
    WS->>DB: "Validate scope & INSERT tunnel_sessions (status=active)"
    WS-->>CLI: "tunnel_ready { sessionId, endpointId }"

    Worker->>WS: "Dispatch event frame (frameId, eventId, attempt, headers, rawBodyBase64)"
    WS->>CLI: "WS Text/JSON Frame: deliver_request"
    CLI->>Local: "HTTP POST (exact decoded rawBody + original HMAC + X-HookLedger-Event-Id)"
    Local-->>CLI: "HTTP 200 / 500 + responseBody + latencyMs"
    CLI->>WS: "WS Frame: deliver_response { frameId, httpStatus, ok, latencyMs, responseBody }"
    WS->>DB: "INSERT delivery_attempts (delivery_channel = ws_tunnel) + UPDATE webhook_events"

    loop "Every 20s"
        CLI->>WS: "heartbeat"
        WS->>DB: "UPDATE tunnel_sessions SET last_heartbeat_at = now()"
    end
```

---

## 3. Out-of-Order Webhook Race Condition (Solved in v1.0)

In production, Stripe and other gateways make **no strict delivery ordering guarantee**. A user can upgrade and immediately cancel within 2 seconds—or a `503` on an earlier `invoice.paid` retries *after* a `customer.subscription.deleted` succeeded.

```mermaid
sequenceDiagram
    autonumber
    participant Stripe as "Stripe"
    participant Ingest as "HookLedger"
    participant StateV01 as "v0.1 Reducer (Ingest Order)"
    participant StateV10 as "v1.0 Reducer (provider_created_at)"

    Note over Stripe: "t=10:00:01Z invoice.paid (active) fails transiently on Stripe -> queued for retry"
    Note over Stripe: "t=10:00:03Z customer.subscription.deleted (canceled)"
    Stripe->>Ingest: "10:00:04Z Delivers subscription.deleted (provider_created_at=10:00:03Z)"
    Stripe->>Ingest: "10:00:35Z Retries invoice.paid (provider_created_at=10:00:01Z)"

    Ingest->>StateV01: "Orders by created_at ASC -> canceled then active"
    Note right of StateV01: "BUG in v0.1: Customer wrongly marked ACTIVE!"

    Ingest->>StateV10: "Orders by provider_created_at ASC -> active (10:00:01Z) then canceled (10:00:03Z)"
    Note right of StateV10: "CORRECT in v1.0: Customer stays CANCELED!"
```

---

## 4. Architecture Decision Records (ADRs)

### ADR-001: Store Exact Raw UTF-8 Bytes (`raw_body`) & Original Headers (`headers_json`)
- **Context**: Webhook HMAC signatures (Stripe `t.rawBody`, Razorpay `rawBody`, LemonSqueezy `rawBody`) are computed over the exact byte stream sent over HTTP. Standard middleware that parses JSON (`await req.json()`) and re-serializes with `JSON.stringify()` alters key order, whitespace, or numeric formatting, invalidating the signature.
- **Decision**: Read `c.req.text()` before `JSON.parse()` ([src/server/app.ts](../src/server/app.ts)) and store `raw_body` + `headers_json` verbatim in `webhook_events`. Forward `event.rawBody` unmodified in [src/server/forwarder.ts](../src/server/forwarder.ts).
- **Consequences**: Downstream apps running official SDKs (`stripe.webhooks.constructEvent`) succeed on both initial forward and replays weeks later (assuming timestamp tolerance allows or `X-HookLedger-Event-Id` is trusted for historical replays). Storage increases slightly (~2x vs compressed stripped JSON), mitigated by flat retention TTLs.

### ADR-002: Monotonic `provider_created_at` Ordering for Entitlement Resolution
- **Context**: v0.1's `deriveProviderEntitlements()` sorts by `created_at ASC, rowid ASC` (when HookLedger received the webhook), which breaks if a provider delivers events out of order.
- **Decision**: v1.0 adds `provider_created_at TIMESTAMPTZ` (populated from canonical provider event timestamps, falling back to ingest `created_at` only if absent) and orders entitlement reduction by `(provider_created_at ASC, created_at ASC, id ASC)`, reconciled with direct read-only billing API pulls.
- **Consequences**: Eliminates stale-retry state regressions; adds one nullable-fallback timestamp column and provider extraction rule per provider in `src/server/providers.ts`.

### ADR-003: Two-Layer Idempotency (`provider_event_id` Ledger Dedupe + `X-HookLedger-Event-Id`)
- **Context**: Billing providers retry on timeouts, while HookLedger also intentionally replays failed events or heals drift. Downstream apps need to distinguish duplicate provider deliveries from intentional replays while remaining idempotent.
- **Decision**:
  1. **Edge Layer**: Deduplicate verified events by `(endpoint_id, provider_event_id)` before creating delivery jobs (`delivery_status = 'duplicate'` in v0.1; atomic `ON CONFLICT` table/index in v1.0).
  2. **Forwarding Layer**: Always strip inbound `x-hookledger-*` headers and inject fresh `X-HookLedger-Event-Id` (stable per canonical event) and `X-HookLedger-Attempt` (incrementing `1, 2, 3...`).
- **Consequences**: Provider retry storms never flood customer apps, while intentional replays preserve full attempt traceability.

### ADR-004: Flat-Rate Workspace Quotas vs. Unbounded Retention
- **Context**: Retaining full raw payloads and delivery attempts forever degrades database query latency and destroys fixed-price unit economics ($12/$29/mo).
- **Decision**: Bound storage and query working sets via tier-aligned quotas (`1k` / `50k` / `250k` monthly events) and automated monthly Postgres partition drops (`7d` Free, `30d` Indie, `90d` Scale). Soft-burst buffers prevent dropping valid paid webhooks during unexpected spikes.
- **Consequences**: Predictable >85% gross margins (detailed in [06-gtm-and-pricing.md](./06-gtm-and-pricing.md)) and constant-time inbox/audit queries.

---

## 5. Failure Modes & Degradation Matrix

| Failure Scenario | Blast Radius | v0.1 Behavior (Current) | v1.0 Target Behavior & Safeguards |
| :--- | :--- | :--- | :--- |
| **Target App Outage / 5xx Surge** | Single endpoint's downstream updates fail | Synchronous forward logs `failed` in `delivery_attempts`; caller receives `200` JSON with `attempt.ok: false`; requires manual replay | Ingest still returns `202` in `<50ms`; worker backs off (`15s` -> `6h` + jitter); per-endpoint circuit breaker trips to `open` after 10 consecutive failures; moves to DLQ + alerts owner; 1-click bulk replay recovers backlog |
| **Out-of-Order Stripe Webhooks** | Affected customer's derived plan/status | Later-arriving older event can overwrite newer status because sort uses ingest `created_at` | `provider_created_at` monotonic sort preserves newer state; nightly direct Stripe `rk_live_` API reconciliation overrides any remaining discrepancy |
| **Provider Signing Secret Rotation** | Events arriving during cutover window | Single `signing_secret` column: rotating immediately rejects in-flight events signed with old secret (`401 rejected_signature`) | Dual-secret verification (`signing_secret_enc` + `secondary_signing_secret_enc` with `secret_rotation_expires_at` 24h overlap) verifies either secret seamlessly |
| **Snapshot Endpoint Timeout / 5xx / Bad JSON** | That endpoint's drift audit run | `POST /api/endpoints/:id/drift-audit` returns `502` (`10_000` ms `AbortSignal.timeout`) and skips creating a `drift_audits` row | Retries `GET` twice with `2s` backoff (`10s` timeout each); logs failed `drift_audits` run status; notifies owner via Slack/Discord without corrupting prior audit history |
| **Clock Skew on `Stripe-Signature`** | Events signed outside `toleranceSeconds` (`300s`) | Rejected with `401` (`Stripe signature timestamp expired` / `outside tolerance`) | Hosted servers sync via NTP; endpoints support configurable `signature_tolerance_seconds`; rejected events remain inspectable (with headers/body) for incident forensics |
| **WebSocket Tunnel Disconnect Mid-Replay** | Active `hookledger listen` session | N/A (`listen` not in v0.1) | Worker times out WS ack after `15s`, marks `delivery_attempts` failed (`tunnel_disconnected`), falls back to retry/DLQ or waits for CLI reconnect |
| **Ingest Payload Flood / Oversized Body** | Worker memory & DB disk | Unbounded `c.req.text()` in v0.1 | `1 MiB` hard body cap (`413 Payload Too Large`) + token-bucket rate limiter per `ingest_key` before DB write |
