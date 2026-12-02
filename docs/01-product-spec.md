# 01 — Product Specification, Personas, Competitive Wedge & User Flows

> **Status & Scope**: This document defines the product vision, target users, competitive positioning, and end-to-end user flows for **HookLedger**. Throughout this suite, every capability explicitly distinguishes between **Shipped in v0.1 Starter** (implemented in this repository today) and **Planned for v1.0 / v1.5 / v2.0**.

---

## 1. Executive Summary & Capability Matrix

HookLedger is a **billing-native webhook ledger, raw-byte replay proxy, and entitlement drift auditor** for SaaS teams. It sits between payment providers (**Stripe**, **Razorpay**, **LemonSqueezy**, **Paddle**, and custom **Generic** webhooks) and your application backend so you never lose a paid upgrade or miss a subscription cancellation.

### Shipped in v0.1 Starter vs. Planned Roadmap

| Capability | Shipped in v0.1 Starter | Planned (v1.0 / v1.5 / v2.0) |
| :--- | :--- | :--- |
| **Raw-Byte HMAC Verification** | `Stripe-Signature` (with `toleranceSeconds` default `300`), `X-Razorpay-Signature`, `X-Signature` (LemonSqueezy), `X-HookLedger-Signature` (Paddle / Generic) via `timingSafeEqual` in [src/server/providers.ts](../src/server/providers.ts) | **v1.0**: Native `Paddle-Signature` (`ts=...;h1=...`), dual-secret zero-downtime rotation (`secondary_signing_secret_enc`) |
| **Immutable Ledger & Dedupe** | SQLite WAL (`node:sqlite`, `HOOKLEDGER_DB_PATH`) storing exact `raw_body` and `headers_json`; rejects invalid signatures (`rejected_signature`) and skips duplicate `provider_event_id` (`duplicate`) | **v1.0**: Monthly-partitioned PostgreSQL + unique dedupe constraint + configurable PII redaction & `7d`/`30d`/`90d` TTL |
| **Webhook Forwarding & Retries** | Synchronous HTTP forwarding in `POST /ingest/:ingestKey` (`10_000` ms timeout, injects `X-HookLedger-Event-Id` and `X-HookLedger-Attempt`) | **v1.0**: `<50ms` `202 Accepted` async queue (`delivery_jobs`), exponential backoff + jitter, per-target circuit breaker, DLQ |
| **Replay & Localhost Debugging** | UI `"Replay to Target"` & `"Replay to Localhost"` + CLI `node src/cli.ts replay <eventId> --to <url>` (server directly calls target URL) | **v1.0**: Outbound WebSocket CLI tunnel (`hookledger listen`) + **v1.5**: Bulk filtered replay (`POST /api/events/bulk-replay`) |
| **Entitlement Drift Audit & Heal** | On-demand UI (`Re-run Drift Audit`, `Replay & Heal`) & CLI `node src/cli.ts drift <endpointId>`; webhook-derived state vs `snapshotUrl` or inline `appSnapshot`; classifies `synced`, `paid_missing_access`, `canceled_retains_access`, `plan_mismatch` | **v1.0**: Direct read-only billing API reconciliation (Stripe `rk_live_`, Razorpay, LemonSqueezy) + monotonic `provider_created_at` ordering + nightly scheduled cron + Slack/Discord/email alerts |
| **Multi-Tenancy & Security** | Single-workspace OSS mode; unauthenticated `/api/*`; plaintext SQLite secrets ([src/server/db.ts](../src/server/db.ts)) | **v1.0**: Auth + workspace RBAC + Postgres RLS, AES-256-GCM envelope encryption, DNS-validated SSRF egress allowlisting |
| **Interactive Incident Sandbox** | Built-in `POST /api/demo/seed` + `/demo/saas/*` seeding 5 signed Stripe events, 1 `401` probe, 1 duplicate, and 2 live drifted customers ready to heal | **v1.5**: Multi-provider sandbox presets (Razorpay INR / LemonSqueezy SaaS scenarios) |

---

## 2. Problem Statement: The Silent Billing Drift Tax

Almost every SaaS team starts with a single webhook handler route (e.g., `/api/webhooks/stripe`). In production, that simple handler quietly leaks revenue and triggers preventable churn in four ways:

1. **Transient Downstream Outages**: A Postgres connection pool spike, Redis lock timeout, or cold-start timeout returns HTTP `500`/`503` during `invoice.paid` or `customer.subscription.deleted`. After provider retries exhaust—or during a misconfigured deploy—your billing provider says **active** while your database stays **free** (*Churn Risk*), or your provider says **canceled** while your database stays **pro** (*Revenue Leak*).
2. **Broken Local Debugging**: Developers copy JSON from the Stripe Dashboard and `curl` it to `localhost:3000`, breaking HMAC verification (`stripe.webhooks.constructEvent`) because whitespace or key ordering changed.
3. **Out-of-Order & Duplicate Deliveries**: Retries and concurrent events arrive out of order, causing an older `invoice.paid` or `customer.subscription.updated` event to overwrite a newer `customer.subscription.deleted` status when handlers naively trust arrival order.
4. **Zero Ongoing Reconciliation**: Webhook logs only tell you whether HTTP `200` was returned—not whether your application's `subscriptions` table actually matches billing reality today.

---

## 3. Target Personas

### Persona A: Solo Indie SaaS Founder ("Maya")
- **Stack**: Next.js App Router, Supabase (Postgres + Auth), Stripe or LemonSqueezy/Razorpay, deployed on Vercel/Fly.io.
- **Scale**: $1k–$25k MRR, 100–3,000 subscribers, 5k–40k webhook events/month.
- **Pain Points**:
  - Cannot afford enterprise entitlement platforms ($99–$500/mo) or webhook queues that jump to $40–$99/mo right after a modest growth month.
  - Lost paying customers who emailed support saying *"I paid 20 minutes ago and my Pro features are still locked"*—and never noticed users who canceled on Stripe but kept Pro access for 4 months.
  - Spends hours trying to reproduce failing production webhooks against `http://localhost:3000`.
- **What Success Looks Like**: Points Stripe/Razorpay at a HookLedger ingest URL, pastes one `GET /api/entitlements-snapshot` route into Next.js, clicks **Load Realistic Billing Incident** to verify the workflow, and sleeps knowing nightly audits catch any drift before customers complain.

### Persona B: Staff / Backend Engineer at a Seed-Stage Startup ("Devon")
- **Stack**: TypeScript/Node or Go monolith, managed PostgreSQL, Stripe + regional gateways (e.g., Razorpay for India), 5–30 engineers.
- **Scale**: $30k–$400k MRR, 150k–250k+ billing events/month, SOC 2 and finance close accuracy requirements.
- **Pain Points**:
  - Legacy `/webhooks/billing` handler breaks intermittently during DB migrations or traffic spikes; engineers have no unified audit log of exact raw HTTP bytes across Stripe and Razorpay.
  - Finance asks *"How many canceled accounts still have active seats?"* and engineering has to write ad-hoc Python reconciliation scripts against the Stripe API every quarter.
  - Does not want to rewrite authorization checks across 40 microservices to adopt a heavyweight entitlement SaaS.
- **What Success Looks Like**: Drops HookLedger in front of the existing webhook controller with zero app code rewrites, runs scheduled drift audits comparing live Stripe `rk_live_` state against Postgres entitlements, and uses `hookledger listen` to debug edge-case webhooks locally in seconds.

---

## 4. Competitive Positioning & Strategic Wedge

| Dimension | **HookLedger** | **Hookdeck** | **Svix** | **Schematic / Stigg** | **Stripe Workbench** | **DIY Postgres Webhook Table** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Job-to-be-Done** | Inbound billing webhook ledger, raw replay, & **entitlement drift auditor** | Generic inbound/outbound event gateway & queue | **Outbound** webhook delivery-as-a-service | Full runtime entitlement, pricing & feature-flag platform | Stripe-only developer inspector & CLI | Basic event dedupe & audit log |
| **Multi-Provider Normalization** | **Yes** (Stripe, Razorpay, LemonSqueezy, Paddle, Generic) | Payload-agnostic (raw JSON only) | Outbound only | Billing-coupled via proprietary sync | Stripe only | Manual per-provider code |
| **Entitlement Drift Audit & Heal** | **Core Wedge**: Compares provider state vs app snapshot (`paid_missing_access`, `canceled_retains_access`, `plan_mismatch`) & 1-click heals | **No** | **No** | Owns state directly (requires replacing app auth checks) | **No** (no visibility into your app DB) | Manual cron scripts you must build & maintain |
| **Raw-Byte HMAC Replay** | **Yes** (`raw_body` + original headers preserved verbatim) | Yes | N/A | N/A | Limited dashboard resend | Only if you store raw unparsed buffers |
| **Localhost Replay Tunnel** | v0.1 CLI/UI direct replay; v1.0 `hookledger listen` WS tunnel | Yes (`hookdeck listen`) | N/A | N/A | Yes (`stripe listen`) | Manual `curl` / `ngrok` |
| **App Lock-In Risk** | **Zero** — proxies to your existing webhook handler + reads 1 JSON snapshot endpoint | Low | Low (for outbound) | **High** — requires migrating gating/flags into vendor SDKs | Stripe-locked | Zero |
| **Pricing & Usage Cliff** | **Flat indie tiers**: $0 OSS / **$12 Indie (50k)** / **$29 Scale (250k)** | Free -> **$39–$99+/mo** usage cliffs | Starts **$40–$299+/mo** | **$99–$500+/mo** | Included (Stripe only) | Eng time & maintenance tax |

### The Strategic Wedge

HookLedger wins a defensible wedge by combining two halves nobody else connects at indie-friendly flat pricing:

1. **Zero-Lock-In Billing Proxy**: Unlike Stigg or Schematic, you do **not** rip out your `user.plan === "pro"` checks or adopt a runtime pricing SDK. HookLedger forwards raw signed webhooks straight to your existing handler.
2. **Closed-Loop Drift Auditing**: Unlike Hookdeck or DIY webhook tables, HookLedger understands `customer_id`, `plan_id`, and `billing_status` across Stripe, Razorpay, LemonSqueezy, Paddle, and Generic JSON—then compares them against what your database *actually* granted and heals drift by replaying the exact failed event.
3. **No $40–$99 Indie Cliff**: Flat predictable tiers (`$12/mo` for 50k events, `$29/mo` for 250k events, plus MIT self-hosted Docker) eliminate surprise overage bills during webhook retry storms.

---

## 5. Detailed User Flows

### Flow 1: Drop-in Ingest, Raw-Body HMAC Verification & Auto-Retry

1. Developer creates an endpoint in HookLedger (`POST /api/endpoints` or UI **Endpoints** tab), supplying `provider`, `targetUrl`, optional `snapshotUrl`, and `signingSecret` (or uses the auto-generated `whsec_...` secret).
2. Developer pastes the generated ingest URL (`https://<host>/ingest/<ingestKey>`) into Stripe/Razorpay/LemonSqueezy/Paddle.
3. **In v0.1 Starter (Shipped)**: `POST /ingest/:ingestKey` reads exact UTF-8 bytes via `c.req.text()`, verifies the provider signature (`Stripe-Signature`, `X-Razorpay-Signature`, `X-Signature`, or `X-HookLedger-Signature`), checks `provider_event_id` deduplication, inserts into `webhook_events`, and **synchronously** calls `forwardEvent` (`POST` to `targetUrl` with original signature headers + `X-HookLedger-Event-Id` and `X-HookLedger-Attempt: 1`).
4. **In v1.0 Production (Planned)**: `POST /ingest/:ingestKey` persists the verified event and atomically enqueues a `delivery_jobs` record, returning `202 Accepted` in `<50ms`. Background workers deliver asynchronously with exponential backoff + jitter and escalate exhausted failures to a Dead-Letter Queue (DLQ).

```mermaid
sequenceDiagram
    autonumber
    participant Provider as "Billing Provider (Stripe / Razorpay)"
    participant Ingest as "HookLedger Ingest API"
    participant DB as "Ledger DB (SQLite v0.1 / Postgres v1.0)"
    participant Worker as "Forwarder (Sync v0.1 / Async Worker v1.0)"
    participant App as "SaaS Target Endpoint"

    Provider->>Ingest: "POST /ingest/:ingestKey (raw bytes + HMAC header)"
    Ingest->>Ingest: "Read raw UTF-8 body before JSON.parse()"
    Ingest->>Ingest: "verifySignature() using timingSafeEqual()"
    alt "Invalid HMAC or Expired Timestamp"
        Ingest->>DB: "INSERT webhook_events (status = rejected_signature)"
        Ingest-->>Provider: "401 Unauthorized (never forwarded)"
    else "Valid Signature & Duplicate provider_event_id"
        Ingest->>DB: "INSERT webhook_events (status = duplicate)"
        Ingest-->>Provider: "200 OK (skipped forwarding)"
    else "Valid New Billing Event"
        Ingest->>DB: "INSERT webhook_events (status = pending)"
        Note over Ingest,Worker: "v0.1 awaits forwardEvent() inline; v1.0 enqueues job and returns 202 Accepted immediately"
        Worker->>App: "POST targetUrl (exact rawBody + X-HookLedger-Event-Id + X-HookLedger-Attempt)"
        alt "App returns 2xx"
            App-->>Worker: "200 OK"
            Worker->>DB: "INSERT delivery_attempts (ok=1) + status = delivered"
        else "App returns 5xx or times out (10s)"
            App-->>Worker: "500 / 503 / Timeout"
            Worker->>DB: "INSERT delivery_attempts (ok=0) + status = failed (v1.0 schedules retry/DLQ)"
        end
    end
```

---

### Flow 2: Localhost Replay Tunnel (`node src/cli.ts replay` v0.1 vs `hookledger listen` Planned)

When a production webhook fails because of a parsing edge case or race condition, engineers need to reproduce it against their local dev server (`http://localhost:3000/webhooks/stripe`) **with the exact original raw bytes and signature headers**.

- **Shipped in v0.1 Starter**:
  - From the **Webhook Inbox** UI: enter `http://localhost:3000/webhooks/stripe` and click **Replay to Localhost** (`triggerSource: "localhost_replay"`).
  - From the CLI ([src/cli.ts](../src/cli.ts)):
    ```bash
    node src/cli.ts replay evt_demo_churn_04 --to http://localhost:3000/webhooks/stripe
    ```
  - *Constraint in v0.1*: Works when the HookLedger server runs locally (or on the same network) and can open an outbound HTTP connection to `--to`.
- **Planned for v1.0 (Phase 3)**:
  - Hosted HookLedger cannot reach a developer's NAT-ed laptop over HTTP.
  - Running `hookledger listen --endpoint ep_... --to http://localhost:3000/webhooks/stripe` opens an authenticated outbound **WebSocket** tunnel (`/ws/tunnel/:endpointId`) from the developer's CLI to HookLedger Cloud, relaying stored or live payloads over the socket to `localhost:3000` without `ngrok` or public port forwarding.

```mermaid
flowchart LR
    Dev["Developer Terminal / UI"] --> Mode{"Deployment Mode"}
    Mode -->|"v0.1 Local / Self-Hosted (Shipped)"| CLI["node src/cli.ts replay evt_123 --to localhost:3000"]
    CLI -->|"POST /api/events/evt_123/replay"| Server["HookLedger Server"]
    Server -->|"Direct HTTP POST (rawBody + original HMAC)"| LocalApp["Local App (localhost:3000)"]

    Mode -->|"v1.0 Hosted Cloud (Planned Phase 3)"| Listen["hookledger listen --endpoint ep_123 --to localhost:3000"]
    Listen <-->|"Outbound WSS (/ws/tunnel/:endpointId)"| Cloud["HookLedger Cloud Control Plane"]
    Listen -->|"Local HTTP POST (rawBody + X-HookLedger-Event-Id)"| LocalApp
```

---

### Flow 3: Nightly Entitlement Drift Audit & 1-Click Heal

HookLedger continuously answers: *"Does my app database agree with billing reality right now?"*

1. **Trigger**:
   - *v0.1 (Shipped)*: Click **Re-run Drift Audit** in the **Entitlement Drift** tab (`POST /api/endpoints/:id/drift-audit`) or run `node src/cli.ts drift <endpointId>`.
   - *v1.0 (Planned)*: Nightly scheduled cron runs per workspace endpoint and pushes Slack/Discord/email alerts whenever `churnRiskCount + revenueLeakCount + planMismatchCount > 0`.
2. **Fetch App Snapshot**: HookLedger calls `GET <snapshotUrl>` with `Authorization: Bearer <snapshotAuthToken>` (or accepts an inline `appSnapshot` array) and normalizes records via `normalizeSnapshotArray` in [src/server/app.ts](../src/server/app.ts).
3. **Derive Expected Provider Entitlements**:
   - *v0.1 (Shipped)*: `deriveProviderEntitlements` in [src/server/reconciler.ts](../src/server/reconciler.ts) replays verified, non-duplicate `webhook_events` chronologically (`ORDER BY created_at ASC, rowid ASC`).
   - *v1.0 (Planned)*: Merges direct read-only billing API state with ledger events ordered monotonically by `provider_created_at`.
4. **Classify Deterministic Drift** (`computeEntitlementDrift` in [src/server/reconciler.ts](../src/server/reconciler.ts)):
   - `paid_missing_access` (**Churn Risk**): Provider is `active`/`trialing` on a paid plan, but app record is missing, `canceled`, or on `free`.
   - `canceled_retains_access` (**Revenue Leak**): Provider is `canceled`/`cancelled`/`past_due`/`unpaid`/`incomplete_expired`/`expired`, but app still grants paid `active`/`trialing` access.
   - `plan_mismatch` (**Plan Mismatch**): Both are paid active, but `providerPlan !== appPlan`.
   - `synced` (**Synced**): Entitlements match.
5. **1-Click Heal**: Clicking **Replay & Heal** on a drifted row calls `POST /api/events/:latestEventId/replay` with `{ triggerSource: "heal" }`. On HTTP `2xx`, `forwarder.ts` stamps `drift_items.healed_at` and the UI immediately re-runs `POST /api/endpoints/:id/drift-audit` to confirm drift dropped to `0`.

```mermaid
flowchart TD
    Start["Trigger Drift Audit (UI / CLI v0.1, Nightly Cron v1.0)"] --> Derive["Derive Provider Entitlements per customer_id"]
    Derive --> Fetch["Fetch App Snapshot from snapshotUrl or inline appSnapshot"]
    Fetch --> Compare{"Compare Provider vs App State"}

    Compare -->|"Provider paid active & App missing or free/canceled"| Churn["paid_missing_access (Churn Risk)"]
    Compare -->|"Provider churned & App paid active"| Leak["canceled_retains_access (Revenue Leak)"]
    Compare -->|"Both paid active & plan_id differs"| Mismatch["plan_mismatch (Plan Mismatch)"]
    Compare -->|"States and plans match"| Synced["synced (In Sync)"]

    Churn --> Heal["Click Replay and Heal (triggerSource = heal)"]
    Leak --> Heal
    Mismatch --> Heal

    Heal --> Forward["Replay latestEventId rawBody to targetUrl"]
    Forward -->|"2xx OK"| Stamp["Set drift_items.healed_at + Re-run Drift Audit"]
    Stamp --> Zero["Verify Drift Drops to 0"]
```

---

### Flow 4: Direct Read-Only Billing Provider API Reconciliation *(Planned for v1.0 / Phase 2)*

Relying purely on stored `webhook_events` has a bootstrap limitation: what about customers who subscribed *before* HookLedger was installed, or webhooks dropped upstream before reaching HookLedger?

In **v1.0 (Phase 2)**, users optionally attach a scoped **read-only billing API key** per endpoint:
- **Stripe**: Restricted Key (`rk_live_...`) with read-only permissions on `customers` and `subscriptions`.
- **Razorpay**: Read-only Key ID / Secret or Subscription Fetch API credentials.
- **LemonSqueezy**: Read-only API token (`GET /v1/subscriptions`).

During an audit or manual `POST /api/endpoints/:id/provider-sync`, HookLedger paginates active/past-due/recently-canceled subscriptions from the provider API, reconciles timestamps using `provider_created_at`, flags customers missing from `webhook_events`, and can synthesize/highlight drifted accounts even if no webhook was ever captured.

```mermaid
flowchart LR
    Trigger["Scheduled Audit or POST /provider-sync (v1.0)"] --> PullAPI["Read-Only Provider API Pull (Stripe rk_live_ / Razorpay / LemonSqueezy)"]
    Trigger --> PullLedger["Ledger Webhook Events (ordered by provider_created_at)"]
    PullAPI --> Merge["Monotonic State Reducer (API Snapshot + Newer Ledger Events)"]
    PullLedger --> Merge
    Merge --> Snapshot["GET /api/entitlements-snapshot (App DB)"]
    Snapshot --> Diff["Compute Drift + Alert Slack/Discord on Non-Zero Drift"]
```

---

## 6. Explicit Non-Goals

To keep HookLedger sharp, trustworthy, and free of bloat, the following are **explicitly out of scope**:

1. **Not a Generic Outbound Webhook Delivery Platform**: HookLedger does not manage customer-configured webhook subscriptions, outbound signing key portals, or multi-tenant customer webhook fan-out (that is **Svix**'s domain). HookLedger protects *your* inbound billing webhooks.
2. **Not an In-App Authorization / Feature-Flag Engine**: HookLedger does not replace `canUserAccessFeature()` checks, usage metering counters, or SDK-driven feature flags inside your product (that is **Stigg** / **Schematic**'s domain).
3. **Not a Payment Processor or Merchant of Record**: HookLedger never collects card details, processes refunds, calculates VAT/GST, or replaces Stripe/Razorpay/LemonSqueezy/Paddle.
4. **Never Directly Mutates Your Production Database**: HookLedger **never** asks for your Postgres `DATABASE_URL` write credentials to `UPDATE users SET plan = 'pro'`. Every heal goes through your own idempotent webhook handler (`targetUrl`) via verified event replay so your business logic, emails, and side effects remain the single source of truth.

---

## Related Documents

- Next: [02-architecture.md](./02-architecture.md) — Current v0.1 vs. Target v1.0 System Architecture, ADRs & Failure Modes
- [03-data-and-api.md](./03-data-and-api.md) — SQLite & Postgres/RLS Schemas and Full API Contract
- [04-security-and-ops.md](./04-security-and-ops.md) — Threat Model, Hardening, Deployment & Runbooks
- [05-roadmap.md](./05-roadmap.md) — Phased Implementation Plan & Verification Gates
- [06-gtm-and-pricing.md](./06-gtm-and-pricing.md) — Pricing, Unit Economics, Distribution & Launch Playbook
