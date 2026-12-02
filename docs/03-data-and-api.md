# 03 — Data Model (SQLite v0.1 -> Postgres v1.0 + RLS) & Full API Contract

> **Scope**: Documents the **Shipped v0.1 Starter** SQLite schema, HTTP API, and CLI specification (verified verbatim against [src/server/db.ts](../src/server/db.ts), [src/server/app.ts](../src/server/app.ts), [src/server/demo.ts](../src/server/demo.ts), [src/shared/types.ts](../src/shared/types.ts), and [src/cli.ts](../src/cli.ts)), followed by the **Planned v1.0** PostgreSQL + Row-Level Security (RLS) schema and API extensions.

---

## 1. v0.1 SQLite Data Model (Shipped)

### Entity-Relationship Diagram (v0.1)

```mermaid
erDiagram
    ENDPOINTS ||--o{ WEBHOOK_EVENTS : "receives"
    ENDPOINTS ||--o{ DRIFT_AUDITS : "audited_by"
    WEBHOOK_EVENTS ||--o{ DELIVERY_ATTEMPTS : "forwarded_via"
    DRIFT_AUDITS ||--o{ DRIFT_ITEMS : "contains"
    WEBHOOK_EVENTS ||--o{ DRIFT_ITEMS : "healed_by_latest_event_id"

    ENDPOINTS {
        TEXT id PK
        TEXT name
        TEXT provider
        TEXT ingest_key UK
        TEXT signing_secret
        TEXT target_url
        TEXT snapshot_url
        TEXT snapshot_auth_token
        TEXT created_at
    }

    WEBHOOK_EVENTS {
        TEXT id PK
        TEXT endpoint_id FK
        TEXT provider
        TEXT provider_event_id
        TEXT event_type
        INTEGER signature_valid
        INTEGER is_duplicate
        TEXT customer_email
        TEXT customer_id
        TEXT subscription_id
        TEXT plan_id
        TEXT billing_status
        INTEGER amount_cents
        TEXT currency
        TEXT headers_json
        TEXT raw_body
        TEXT delivery_status
        TEXT created_at
    }

    DELIVERY_ATTEMPTS {
        TEXT id PK
        TEXT event_id FK
        TEXT target_url
        TEXT trigger_source
        INTEGER http_status
        INTEGER ok
        INTEGER latency_ms
        TEXT response_body
        TEXT error_message
        TEXT created_at
    }

    DRIFT_AUDITS {
        TEXT id PK
        TEXT endpoint_id FK
        INTEGER total_checked
        INTEGER synced_count
        INTEGER churn_risk_count
        INTEGER revenue_leak_count
        INTEGER plan_mismatch_count
        TEXT created_at
    }

    DRIFT_ITEMS {
        TEXT id PK
        TEXT audit_id FK
        TEXT customer_email
        TEXT customer_id
        TEXT provider_plan
        TEXT provider_status
        TEXT app_plan
        TEXT app_status
        TEXT drift_kind
        TEXT latest_event_id
        TEXT healed_at
    }
```

### Exact v0.1 SQLite DDL (`src/server/db.ts`)

Opened via `node:sqlite` (`DatabaseSync`) at `HOOKLEDGER_DB_PATH` (defaults to `data/hookledger.db` relative to `process.cwd()`):

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS endpoints (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  provider TEXT NOT NULL,
  ingest_key TEXT NOT NULL UNIQUE,
  signing_secret TEXT NOT NULL,
  target_url TEXT NOT NULL,
  snapshot_url TEXT,
  snapshot_auth_token TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_events (
  id TEXT PRIMARY KEY,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  provider_event_id TEXT,
  event_type TEXT NOT NULL,
  signature_valid INTEGER NOT NULL,
  is_duplicate INTEGER NOT NULL DEFAULT 0,
  customer_email TEXT,
  customer_id TEXT,
  subscription_id TEXT,
  plan_id TEXT,
  billing_status TEXT,
  amount_cents INTEGER,
  currency TEXT,
  headers_json TEXT NOT NULL,
  raw_body TEXT NOT NULL,
  delivery_status TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS delivery_attempts (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL REFERENCES webhook_events(id) ON DELETE CASCADE,
  target_url TEXT NOT NULL,
  trigger_source TEXT NOT NULL,
  http_status INTEGER,
  ok INTEGER NOT NULL,
  latency_ms INTEGER NOT NULL,
  response_body TEXT,
  error_message TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drift_audits (
  id TEXT PRIMARY KEY,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  total_checked INTEGER NOT NULL,
  synced_count INTEGER NOT NULL,
  churn_risk_count INTEGER NOT NULL,
  revenue_leak_count INTEGER NOT NULL,
  plan_mismatch_count INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drift_items (
  id TEXT PRIMARY KEY,
  audit_id TEXT NOT NULL REFERENCES drift_audits(id) ON DELETE CASCADE,
  customer_email TEXT,
  customer_id TEXT NOT NULL,
  provider_plan TEXT,
  provider_status TEXT,
  app_plan TEXT,
  app_status TEXT,
  drift_kind TEXT NOT NULL,
  latest_event_id TEXT,
  healed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_webhook_events_endpoint_created
  ON webhook_events(endpoint_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_webhook_events_dedupe
  ON webhook_events(endpoint_id, provider_event_id, signature_valid, is_duplicate);
CREATE INDEX IF NOT EXISTS idx_delivery_attempts_event
  ON delivery_attempts(event_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_drift_audits_endpoint
  ON drift_audits(endpoint_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_drift_items_audit
  ON drift_items(audit_id);
```

### Canonical ID Formats & Enums (`src/shared/types.ts`)

- **ID Prefixes**: `ep_` (endpoints), `ing_` / `ing_demo_` (ingest keys), `whsec_` / `whsec_demo_` (signing secrets), `evt_` (webhook events), `att_` (delivery attempts), `aud_` (drift audits), `dit_` (drift items).
- **`PROVIDERS`**: `stripe`, `razorpay`, `lemonsqueezy`, `paddle`, `generic`.
- **`DELIVERY_STATUSES`**: `pending`, `delivered`, `failed`, `rejected_signature`, `duplicate` (v1.0 adds `dead_letter`).
- **`DRIFT_KINDS`**: `synced`, `paid_missing_access`, `canceled_retains_access`, `plan_mismatch`.

---

## 2. v1.0 Target PostgreSQL Schema & Row-Level Security *(Planned)*

### Multi-Tenant Core Tables, Partitioning, Queue & Tunnel Sessions

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Identity & Tenancy
CREATE TABLE users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL UNIQUE,
  name TEXT,
  password_hash TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE workspaces (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  plan_tier TEXT NOT NULL DEFAULT 'free' CHECK (plan_tier IN ('free', 'indie', 'scale')),
  monthly_event_quota INTEGER NOT NULL DEFAULT 1000,
  retention_days INTEGER NOT NULL DEFAULT 7,
  stripe_customer_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE workspace_members (
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'member', 'readonly')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, user_id)
);

CREATE TABLE api_keys (
  id TEXT PRIMARY KEY, -- e.g. key_...
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE, -- SHA-256 of raw API key
  scopes TEXT[] NOT NULL DEFAULT ARRAY['read', 'replay', 'tunnel'],
  last_used_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Endpoints (Encrypted Secrets + Zero-Downtime Rotation + Provider API Sync)
CREATE TABLE endpoints (
  id TEXT PRIMARY KEY, -- ep_...
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN ('stripe', 'razorpay', 'lemonsqueezy', 'paddle', 'generic')),
  ingest_key TEXT NOT NULL UNIQUE,
  signing_secret_enc BYTEA NOT NULL,
  secondary_signing_secret_enc BYTEA,
  secret_rotation_expires_at TIMESTAMPTZ,
  secret_last4 TEXT NOT NULL,
  provider_api_key_enc BYTEA, -- Optional Stripe rk_live_ / Razorpay / LemonSqueezy read-only key
  target_url TEXT NOT NULL,
  snapshot_url TEXT,
  snapshot_auth_token_enc BYTEA,
  retry_policy_json JSONB NOT NULL DEFAULT '{"maxAttempts": 6, "backoffSeconds": [15, 60, 300, 900, 3600, 21600]}'::jsonb,
  redaction_fields_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  circuit_state TEXT NOT NULL DEFAULT 'closed' CHECK (circuit_state IN ('closed', 'open', 'half_open')),
  circuit_opened_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. Monthly-Partitioned Immutable Event Ledger
CREATE TABLE webhook_events (
  id TEXT NOT NULL, -- evt_...
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  provider_event_id TEXT,
  provider_created_at TIMESTAMPTZ, -- Canonical upstream timestamp for monotonic ordering
  event_type TEXT NOT NULL,
  signature_valid BOOLEAN NOT NULL,
  is_duplicate BOOLEAN NOT NULL DEFAULT FALSE,
  duplicate_of_event_id TEXT,
  customer_email TEXT,
  customer_id TEXT,
  subscription_id TEXT,
  plan_id TEXT,
  billing_status TEXT,
  amount_cents INTEGER,
  currency TEXT,
  headers_json JSONB NOT NULL,
  raw_body TEXT NOT NULL,
  delivery_status TEXT NOT NULL CHECK (
    delivery_status IN ('pending', 'delivered', 'failed', 'rejected_signature', 'duplicate', 'dead_letter')
  ),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

-- Example monthly partition:
CREATE TABLE webhook_events_2026_12 PARTITION OF webhook_events
  FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');

-- Race-free idempotency partial index (applied on unpartitioned events or per-partition;
-- cross-month uniqueness uses webhook_event_dedupe below because Postgres partitioned unique
-- indexes require the partition key created_at).
CREATE UNIQUE INDEX uq_webhook_events_idempotency
  ON webhook_events_2026_12 (endpoint_id, provider_event_id, created_at)
  WHERE signature_valid = TRUE AND is_duplicate = FALSE;

-- Cross-partition atomic dedupe index table (for retention-aligned monthly partitions):
CREATE TABLE webhook_event_dedupe (
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  provider_event_id TEXT NOT NULL,
  canonical_event_id TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (endpoint_id, provider_event_id)
);

-- Note: If running unpartitioned Postgres (e.g. single-node self-host), use directly:
-- CREATE UNIQUE INDEX uq_webhook_events_idempotency_flat
--   ON webhook_events (endpoint_id, provider_event_id)
--   WHERE signature_valid = TRUE AND is_duplicate = FALSE;

-- 4. Durable Async Delivery Queue & DLQ
CREATE TABLE delivery_jobs (
  id TEXT PRIMARY KEY, -- job_...
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  event_id TEXT NOT NULL,
  event_created_at TIMESTAMPTZ NOT NULL,
  trigger_source TEXT NOT NULL DEFAULT 'initial',
  target_url_override TEXT,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'processing', 'completed', 'dead_letter')),
  attempt_count INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 6,
  next_run_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  locked_by TEXT,
  locked_at TIMESTAMPTZ,
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (event_id, event_created_at) REFERENCES webhook_events(id, created_at) ON DELETE CASCADE
);

CREATE INDEX idx_delivery_jobs_poll
  ON delivery_jobs (status, next_run_at ASC)
  WHERE status = 'queued';

CREATE TABLE delivery_attempts (
  id TEXT PRIMARY KEY,
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  job_id TEXT REFERENCES delivery_jobs(id) ON DELETE SET NULL,
  event_id TEXT NOT NULL,
  event_created_at TIMESTAMPTZ NOT NULL,
  target_url TEXT NOT NULL,
  trigger_source TEXT NOT NULL,
  delivery_channel TEXT NOT NULL DEFAULT 'http' CHECK (delivery_channel IN ('http', 'ws_tunnel')),
  http_status INTEGER,
  ok BOOLEAN NOT NULL,
  latency_ms INTEGER NOT NULL,
  response_body TEXT,
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (event_id, event_created_at) REFERENCES webhook_events(id, created_at) ON DELETE CASCADE
);

-- 5. Drift Audits & Items
CREATE TABLE drift_audits (
  id TEXT PRIMARY KEY,
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  source_mode TEXT NOT NULL DEFAULT 'ledger_only' CHECK (source_mode IN ('ledger_only', 'provider_api_merged')),
  total_checked INTEGER NOT NULL,
  synced_count INTEGER NOT NULL,
  churn_risk_count INTEGER NOT NULL,
  revenue_leak_count INTEGER NOT NULL,
  plan_mismatch_count INTEGER NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE drift_items (
  id TEXT PRIMARY KEY,
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  audit_id TEXT NOT NULL REFERENCES drift_audits(id) ON DELETE CASCADE,
  customer_email TEXT,
  customer_id TEXT NOT NULL,
  provider_plan TEXT,
  provider_status TEXT,
  app_plan TEXT,
  app_status TEXT,
  drift_kind TEXT NOT NULL,
  latest_event_id TEXT,
  healed_at TIMESTAMPTZ
);

-- 6. Localhost WebSocket Tunnel Sessions
CREATE TABLE tunnel_sessions (
  id TEXT PRIMARY KEY, -- tun_...
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  api_key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
  target_local_url TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disconnected')),
  connected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  disconnected_at TIMESTAMPTZ
);
```

### PostgreSQL Row-Level Security (RLS) Policies *(Planned)*

Every authenticated `/api/*` request executes inside a transaction or pooled session that sets `SET LOCAL app.current_workspace_id = '<uuid>';`:

```sql
ALTER TABLE endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE drift_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE drift_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE tunnel_sessions ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_endpoints ON endpoints
  USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
  WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

CREATE POLICY tenant_isolation_events ON webhook_events
  USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
  WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

CREATE POLICY tenant_isolation_jobs ON delivery_jobs
  USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
  WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

CREATE POLICY tenant_isolation_attempts ON delivery_attempts
  USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
  WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

CREATE POLICY tenant_isolation_audits ON drift_audits
  USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
  WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

CREATE POLICY tenant_isolation_drift_items ON drift_items
  USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
  WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

CREATE POLICY tenant_isolation_tunnels ON tunnel_sessions
  USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
  WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);
```

*(Public ingest `POST /ingest/:ingestKey` and background worker dispatch run under a narrow `SECURITY DEFINER` lookup / dedicated worker role that binds `app.current_workspace_id` once `endpoint_id` is resolved.)*

---

## 3. v0.1 HTTP API & CLI Contract (Shipped)

Default server base URL: `http://127.0.0.1:4521` (configurable via `HOST` and `PORT`; Vite dev proxy runs on `http://127.0.0.1:4520`).

### Health

#### `GET /api/health`
- **Response `200 OK`**:
```json
{
  "ok": true,
  "service": "hookledger",
  "timestamp": "2026-12-02T05:00:00.000Z"
}
```

### Webhook Ingest

#### `POST /ingest/:ingestKey`
Verifies raw-byte HMAC against the endpoint's `provider` and `signingSecret` before JSON parsing:
- `stripe`: `Stripe-Signature` (`t=<sec>,v1=<hex>`, `toleranceSeconds: 300`, HMAC over `${timestamp}.${rawBody}`)
- `razorpay`: `X-Razorpay-Signature` (HMAC over `rawBody`)
- `lemonsqueezy`: `X-Signature` (HMAC over `rawBody`)
- `paddle` / `generic`: `X-HookLedger-Signature` (optional `sha256=` prefix, HMAC over `rawBody`)

- **Responses**:
  - `404 Not Found`: `{ "error": "Endpoint not found" }`
  - `400 Bad Request` (signature valid, body invalid JSON): `{ "error": "Invalid JSON payload" }`
  - `401 Unauthorized` (invalid/expired signature; stored as `rejected_signature`, never forwarded):
    ```json
    {
      "ok": false,
      "rejected": true,
      "reason": "Invalid Stripe signature",
      "event": { "id": "evt_...", "signatureValid": false, "deliveryStatus": "rejected_signature" }
    }
    ```
  - `200 OK` (duplicate `providerEventId`, skipped forwarding):
    ```json
    {
      "ok": true,
      "duplicate": true,
      "duplicateOfEventId": "evt_1a2b3c4d5e6f7a8b",
      "event": { "id": "evt_...", "isDuplicate": true, "deliveryStatus": "duplicate" }
    }
    ```
  - `200 OK` (new valid event synchronously forwarded in v0.1; **`202 Accepted` planned in v1.0**):
    ```json
    {
      "ok": true,
      "duplicate": false,
      "event": {
        "id": "evt_9a8b7c6d5e4f3a2b",
        "endpointId": "ep_1a2b3c4d5e6f7a",
        "provider": "stripe",
        "providerEventId": "evt_stripe_123",
        "eventType": "invoice.paid",
        "signatureValid": true,
        "isDuplicate": false,
        "customerEmail": "maya@northstarlabs.io",
        "customerId": "cus_northstar_01",
        "subscriptionId": "sub_northstar_01",
        "planId": "team_annual",
        "billingStatus": "active",
        "amountCents": 24000,
        "currency": "USD",
        "headers": { "content-type": "application/json", "stripe-signature": "t=...,v1=..." },
        "rawBody": "{\"id\":\"evt_stripe_123\",...}",
        "deliveryStatus": "delivered",
        "createdAt": "2026-12-02T05:00:00.000Z"
      },
      "attempt": {
        "id": "att_1122334455667788",
        "eventId": "evt_9a8b7c6d5e4f3a2b",
        "targetUrl": "https://api.example.com/webhooks/stripe",
        "triggerSource": "initial",
        "httpStatus": 200,
        "ok": true,
        "latencyMs": 18,
        "responseBody": "{\"ok\":true}",
        "errorMessage": null,
        "createdAt": "2026-12-02T05:00:00.018Z"
      }
    }
    ```

### Endpoints Management

#### `GET /api/endpoints`
- **Response `200 OK`**: `{ "endpoints": EndpointRecord[] }` *(Note: v0.1 returns unmasked `signingSecret` and `snapshotAuthToken`; v1.0 masks secrets server-side).*

#### `POST /api/endpoints`
Accepts camelCase or snake_case fields:
- **Request JSON**:
```json
{
  "name": "Production Stripe Billing",
  "provider": "stripe",
  "targetUrl": "https://api.myapp.com/webhooks/stripe",
  "snapshotUrl": "https://api.myapp.com/api/entitlements-snapshot",
  "snapshotAuthToken": "tok_snapshot_secret",
  "signingSecret": "whsec_optional_custom_secret"
}
```
- **Response `201 Created`**: `{ "endpoint": EndpointRecord }` (auto-generates `ingestKey` `ing_...` and `signingSecret` `whsec_...` if omitted). `400` on missing `name`, unsupported `provider`, or non-`http:`/`https:` URL.

#### `DELETE /api/endpoints/:id`
- **Response `200 OK`**: `{ "deleted": true, "id": "ep_..." }` (`404` if missing; cascades to events, attempts, and audits).

#### `POST /api/endpoints/:id/test-event`
Generates, signs, and ingests a synthetic payload against `/ingest/:ingestKey`.
- **Request JSON** (all optional):
```json
{
  "scenario": "paid",
  "customerEmail": "billing-test@example.com",
  "customerId": "cus_test_123",
  "planId": "pro_monthly"
}
```
  - `scenario`: `"paid"` (default), `"canceled"`, or `"invalid_signature"`.
- **Response**: Proxies the `/ingest/:ingestKey` status (`200`, `401`, or `500`) and JSON payload.

### Events & Replay

#### `GET /api/events`
- **Query Params**:
  - `endpointId` (exact match)
  - `status` (`pending` | `delivered` | `failed` | `rejected_signature` | `duplicate`)
  - `provider` (`stripe` | `razorpay` | `lemonsqueezy` | `paddle` | `generic`)
  - `q` (case-insensitive substring match against `customer_email`, `customer_id`, `event_type`, `provider_event_id`, `plan_id`, `id`)
  - `limit` (default `100`, capped at `500`)
- **Response `200 OK`**: `{ "events": WebhookEventRecord[] }`

#### `GET /api/events/:id`
- **Response `200 OK`**: `{ "event": WebhookEventRecord, "attempts": DeliveryAttemptRecord[] }` (`404` if missing).

#### `POST /api/events/:id/replay`
- **Request JSON** (all optional):
```json
{
  "targetUrl": "http://localhost:3000/webhooks/stripe",
  "triggerSource": "localhost_replay"
}
```
  - `triggerSource` defaults to `"localhost_replay"` when `targetUrl` is provided, otherwise `"manual"`. Passing `"heal"` updates `drift_items.healed_at` upon HTTP `2xx`.
- **Response `200 OK`**: `{ "ok": boolean, "event": WebhookEventRecord, "attempt": DeliveryAttemptRecord }`

### Entitlement Drift Audits

#### `POST /api/endpoints/:id/drift-audit`
- **Request JSON**:
  - Option A (inline snapshot): `{ "appSnapshot": [{ "customerId": "cus_123", "customerEmail": "a@b.com", "planId": "pro_monthly", "status": "active" }] }`
  - Option B (pull from configured `snapshotUrl`): `{}`
- **Response `200 OK`**:
```json
{
  "audit": {
    "id": "aud_1122334455667788",
    "endpointId": "ep_1a2b3c4d5e6f7a",
    "totalChecked": 5,
    "syncedCount": 3,
    "churnRiskCount": 1,
    "revenueLeakCount": 1,
    "planMismatchCount": 0,
    "createdAt": "2026-12-02T05:05:00.000Z",
    "items": [
      {
        "id": "dit_aabbccddeeff0011",
        "auditId": "aud_1122334455667788",
        "customerEmail": "daniel@orbitanalytics.io",
        "customerId": "cus_orbit_04",
        "providerPlan": "pro_monthly",
        "providerStatus": "active",
        "appPlan": "free",
        "appStatus": "free",
        "driftKind": "paid_missing_access",
        "latestEventId": "evt_...",
        "healedAt": null
      }
    ]
  }
}
```
- **Error Responses**: `400` if neither `appSnapshot` nor `snapshotUrl` exists; `502` if `snapshotUrl` returns non-2xx, times out (`10_000` ms), or returns an unrecognized format.

#### `GET /api/endpoints/:id/drift-audits`
- **Response `200 OK`**: `{ "audits": DriftAuditRecord[] }` (newest first, with nested `items`).

### Built-In Demo Sandbox

#### `POST /api/demo/seed`
Seeds `"Acme SaaS — Stripe Billing"`, resets in-memory `DemoState`, ingests 5 signed Stripe events (`evt_demo_sync_01`, `evt_demo_sync_02`, `evt_demo_sync_03`, `evt_demo_churn_04` hitting simulated `500`, `evt_demo_leak_05` hitting simulated `503`), 1 invalid-signature probe (`evt_demo_probe_bad_sig`), and 1 duplicate delivery of `evt_demo_sync_01`, then executes `runDriftAudit`.
- **Response `201 Created`**: `{ "endpoint": EndpointRecord, "events": WebhookEventRecord[], "driftAudit": DriftAuditRecord }`

#### `POST /demo/saas/webhook` & `GET /demo/saas/entitlements`
In-memory simulated SaaS application target and entitlement store used by the sandbox.

### v0.1 CLI Reference ([src/cli.ts](../src/cli.ts))

```bash
node src/cli.ts replay <eventId> [--to <url>] [--server <url>] [--json]
node src/cli.ts drift <endpointId> [--server <url>] [--json]
```

| Flag / Env Var | Description |
| :--- | :--- |
| `--to <url>` (or `--to=<url>`) | Override target URL for `replay` (sets `triggerSource: "localhost_replay"`) |
| `--server <url>` (or `--server=<url>`) | HookLedger API base URL (default: `process.env.HOOKLEDGER_SERVER ?? "http://127.0.0.1:4521"`) |
| `--json` | Emit raw JSON response for scripting/CI |
| `-h`, `--help` | Show usage and exit |

---

## 4. Planned v1.0 API & Snapshot Contract Extensions *(Planned)*

### New Control Plane Endpoints (v1.0)

| Method & Path | Purpose | Key Request / Behavior |
| :--- | :--- | :--- |
| `PATCH /api/endpoints/:id` | Update mutable endpoint config | `{ targetUrl?, snapshotUrl?, snapshotAuthToken?, retryPolicy?, redactionFields? }` |
| `POST /api/endpoints/:id/rotate-secret` | Zero-downtime secret rotation | `{ newSigningSecret?, overlapHours?: 24 }` -> moves current secret to `secondary_signing_secret_enc` until `secret_rotation_expires_at` |
| `POST /api/endpoints/:id/reveal-secret` | Audited secret inspection | Requires owner/member RBAC; writes `audit_logs`; returns full secret once |
| `POST /api/events/bulk-replay` | Rate-limited batch recovery | `{ endpointId, status?: "failed" \| "dead_letter", from?, to?, eventType?, limit?: 500 }` -> enqueues `delivery_jobs` |
| `POST /api/endpoints/:id/provider-sync` | Direct billing API pull | Uses encrypted `provider_api_key_enc` (`Stripe rk_live_`, Razorpay, LemonSqueezy) and runs monotonic merge + drift audit |
| `GET /ws/tunnel/:endpointId` | WebSocket localhost tunnel | Upgrades to WSS with `Authorization: Bearer hl_key_...`; streams `deliver_request` / `deliver_response` frames |

### Standard Application `GET /api/entitlements-snapshot` Contract

HookLedger expects your application's `snapshotUrl` to expose a lightweight read-only endpoint returning your app's current customer entitlements.

- **Outbound Request Headers from HookLedger**:
  - `Accept: application/json`
  - `Authorization: Bearer <snapshotAuthToken>` *(when configured)*
  - **Planned v1.0**: `X-HookLedger-Endpoint-Id: <ep_...>`, `X-HookLedger-Timestamp: <unix_sec>`, `X-HookLedger-Signature: sha256=<hmac>`
- **Response JSON Format** (`normalizeSnapshotArray` in [src/server/app.ts](../src/server/app.ts) already accepts top-level array or `{ entitlements | items | records | appSnapshot }` with camelCase or snake_case keys):

```json
{
  "entitlements": [
    {
      "customerId": "cus_northstar_01",
      "customerEmail": "maya@northstarlabs.io",
      "planId": "team_annual",
      "status": "active"
    },
    {
      "customerId": "cus_orbit_04",
      "customerEmail": "daniel@orbitanalytics.io",
      "planId": "free",
      "status": "free"
    }
  ],
  "nextCursor": null
}
```

- **Canonical `status` values recognized by `reconciler.ts`**:
  - Paid active: `"active"`, `"trialing"` (provided `planId` is non-null and not `"free"`)
  - Churned / inactive: `"canceled"`, `"cancelled"`, `"past_due"`, `"unpaid"`, `"incomplete_expired"`, `"expired"`, `"free"`
- **Planned v1.0 Pagination**: For apps with >5,000 customers, `GET /api/entitlements-snapshot?cursor=<token>&limit=1000` returns `nextCursor` so HookLedger pages snapshots cleanly within the 10s HTTP timeout per page.
