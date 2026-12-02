# 04 — Threat Model, Hardening Checklist, Deployment Topology & Ops Runbook

> **Scope**: Audits concrete security gaps present in the **Shipped v0.1 Starter** (`src/server/db.ts`, `src/server/app.ts`, `src/client/App.tsx`) and defines the mandatory hardening controls, deployment topologies, SLIs/SLOs, and operational runbooks for **v1.0 Production**.

---

## 1. Security Posture Audit: v0.1 Starter vs. v1.0 Threat Model

HookLedger v0.1 was intentionally scoped as a local single-user OSS starter and interactive sandbox. **Do not expose v0.1 directly to the public internet without placing it behind auth and hardening the 4 threat surfaces below.**

### Threat Matrix

| Threat Area | Observed v0.1 Starter Behavior (Verified in Code) | Exploit / Failure Risk | v1.0 Production Mitigation |
| :--- | :--- | :--- | :--- |
| **1. Plaintext Secrets & Unauthenticated `/api/*`** | `endpoints.signing_secret` and `snapshot_auth_token` are stored in plaintext SQLite ([src/server/db.ts](../src/server/db.ts)); `GET /api/endpoints` returns full unmasked `EndpointRecord` fields ([src/server/app.ts](../src/server/app.ts)); [src/client/App.tsx](../src/client/App.tsx) masks secrets only in UI state; `/api/*` has no auth middleware | Any caller able to reach port `4521` can read all Stripe signing secrets, snapshot Bearer tokens, and customer billing PII, or delete endpoints | **AES-256-GCM envelope encryption** (DEK per record + KMS/env KEK with `key_version` & AAD); write-only API responses masking secrets (`whsec_••••a91c`, `hasSnapshotAuthToken: true`); audited `reveal-secret` + session/API-key auth + Postgres RLS |
| **2. Outbound SSRF & Replay Amplification** | `parseHttpUrl()` in [src/server/app.ts](../src/server/app.ts) checks only `http:` / `https:`; `forwardEvent()` and `POST /api/endpoints/:id/drift-audit` call `fetch()` directly on `targetUrl`, `snapshotUrl`, or replay `targetUrl`; no max request body limit on `c.req.text()` | Hosted multi-tenant attacker sets `targetUrl = "http://169.254.169.254/latest/meta-data/"` or internal RFC1918 ports (`127.0.0.1`, `10.0.0.5:5432`), or floods large payloads / replays | **DNS-validated egress filter** at socket connect time blocking loopback, RFC1918, link-local, metadata (`169.254.169.254`), and redirects; localhost debugging routed exclusively via outbound `hookledger listen` WSS tunnel; `1 MiB` raw body cap (`413`); per-endpoint replay rate limits |
| **3. Idempotency Race & Secret Rotation Drops** | `POST /ingest/:ingestKey` runs `SELECT ... LIMIT 1` before `INSERT` ([src/server/app.ts](../src/server/app.ts)); `endpoints` stores a single `signing_secret` column | Concurrent duplicate provider deliveries pass `SELECT` simultaneously and forward twice; rotating Stripe secrets causes 401 drops for in-flight events | **Atomic DB uniqueness** (`webhook_event_dedupe` / partial unique index with `ON CONFLICT DO NOTHING`); dual active secrets (`signing_secret_enc` + `secondary_signing_secret_enc`) with 24h overlap |
| **4. Unbounded PII Retention** | `customer_email`, `headers_json`, and `raw_body` persist indefinitely in SQLite with no field redaction or TTL purge | Violates GDPR/CCPA minimization and bloats database backups over months | Configurable **JSON field redaction** + encrypted-at-rest payloads + automated partition drop / purge (`7d` Free, `30d` Indie, `90d` Scale) |

---

## 2. Deep-Dive Hardening Specifications

### 2.1 Envelope Encryption & Write-Only Secret Masking
- **Key Hierarchy**:
  - **KEK (Key Encryption Key)**: 256-bit master key loaded from Cloud KMS (AWS KMS / GCP KMS / Fly Secrets `HOOKLEDGER_MASTER_KEY_V1`), never stored in Postgres.
  - **DEK (Data Encryption Key)**: Fresh 256-bit random key generated per endpoint secret write, used with **AES-256-GCM** (`12-byte` random IV, `16-byte` auth tag) and Additional Authenticated Data (`AAD = "${workspaceId}:${endpointId}:${fieldName}"`) to prevent ciphertext swapping across tenants.
  - **Envelope Format**: `v1:<keyVersion>:<b64(wrappedDek)>:<b64(iv)>:<b64(tag)>:<b64(ciphertext)>`.
- **API Masking Rules**:
  - `GET /api/endpoints` and `POST /api/endpoints` (after creation) return `signingSecretMasked: "whsec_••••" + secretLast4`, `hasSnapshotAuthToken: boolean`, and `hasProviderApiKey: boolean`.
  - Full secret inspection requires `POST /api/endpoints/:id/reveal-secret` (RBAC `owner` or `member`, logged to `audit_logs` with actor IP/user ID).

### 2.2 DNS-Validated Egress Allowlisting (SSRF Defense)
When running in multi-tenant hosted mode (`HOOKLEDGER_EGRESS_MODE=strict`), every outbound HTTP request (`forwardEvent`, `drift-audit`, test-event, Slack/Discord notifier) must use a custom `http.Agent` / `undici` `connect` lookup hook that validates the **resolved IP address right before TCP connect** (preventing TOCTOU DNS rebinding):

- **Blocked IPv4 Ranges**:
  - `0.0.0.0/8` (current network)
  - `10.0.0.0/8` (RFC1918)
  - `100.64.0.0/10` (CGNAT)
  - `127.0.0.0/8` (loopback)
  - `169.254.0.0/16` (link-local & AWS/GCP/Azure metadata `169.254.169.254`)
  - `172.16.0.0/12` (RFC1918)
  - `192.168.0.0/16` (RFC1918)
  - `224.0.0.0/4`, `240.0.0.0/4` (multicast/reserved)
- **Blocked IPv6 Ranges**: `::1/128`, `fc00::/7` (ULA), `fe80::/10` (link-local), `::ffff:0:0/96` (mapped IPv4 checked against the IPv4 blocklist).
- **Additional Guards**:
  - Enforce `redirect: "manual"` on outbound `fetch` so `302 Location: http://169.254.169.254/...` cannot bypass initial URL validation.
  - Enforce `HTTPS` for hosted production targets (configurable override `HOOKLEDGER_ALLOW_PRIVATE_TARGETS=true` **only** for self-hosted Docker OSS instances inside trusted private VPCs).
  - Localhost debugging on hosted Cloud works exclusively via the outbound-initiated `hookledger listen` WebSocket tunnel.

### 2.3 Ingest Caps, Rate Limiting & Cryptographic Verification
- **Raw Body Limit**: Stream and reject bodies exceeding `1_048_576` bytes (`1 MiB`) with `413 Payload Too Large` before allocating full strings or writing DB rows.
- **Per-Endpoint Rate Limits**: Token bucket per `ingest_key` (e.g., `200 req/sec` burst) and per workspace on `/api/events/:id/replay` (`30 req/min`) and `/api/events/bulk-replay` (`5 jobs/hour`).
- **Dual-Secret Verification**: During secret rotation, `verifySignature()` tries `signing_secret_enc`; if it fails and `secondary_signing_secret_enc` is within `secret_rotation_expires_at`, it checks the secondary secret before returning `401`.
- **Native Provider Headers**: Preserve existing v0.1 verifiers (`Stripe-Signature`, `X-Razorpay-Signature`, `X-Signature`, `X-HookLedger-Signature`) and add native `Paddle-Signature` (`ts=...;h1=...`) in v1.0.

### 2.4 PII Minimization & The Raw-Body Cryptographic Trade-off
- **The Trade-off**: Billing HMAC signatures (`Stripe-Signature`, `X-Razorpay-Signature`, `X-Signature`) cover the **exact unmodified `raw_body` bytes**. Modifying `raw_body` in place (e.g., replacing `customer_email` with `"[REDACTED]"`) permanently breaks downstream `stripe.webhooks.constructEvent()` verification on future replays!
- **HookLedger's Two-Mode Solution**:
  1. **Strict Raw Mode (Default)**: Encrypt `raw_body` at rest (or workspace-scoped disk encryption), redact PII in UI/CSV exports/logs when `redaction_fields_json` is configured, and enforce strict `7d`/`30d`/`90d` TTL partition drops.
  2. **Destructive Redaction Mode (Opt-In)**: Scrub configured JSON keys (`customer_email`, `billing_details`, `address`) prior to DB persistence, and re-sign forwarded replays using `X-HookLedger-Signature` (downstream apps verify HookLedger's signature instead of upstream Stripe HMAC).

---

## 3. Hardening Checklist

| Control | Target Milestone | Verification Gate |
| :--- | :--- | :--- |
| `1 MiB` ingest body limit (`413`) + per-endpoint rate limiting | Phase 1 | Automated test sending 1.1 MiB payload returns `413` before DB insert |
| Race-free `webhook_event_dedupe` / partial unique index | Phase 1 | `Promise.all` sending 10 concurrent identical signed events forwards exactly **1** time |
| AES-256-GCM secret encryption + masked `GET /api/endpoints` | Phase 1 | API integration test asserts `signingSecret` is never returned in plaintext on `GET` |
| DNS-checked SSRF egress filter blocking `127.0.0.1` / `169.254.169.254` / `302` redirects | Phase 1 | Integration test verifies `targetUrl` & `snapshotUrl` pointing to loopback/metadata return `400`/`403` when strict egress is enabled |
| Session / API-key auth + Postgres RLS tenant isolation | Phase 2 | Cross-tenant SQL/API test proves Workspace A cannot read/replay Workspace B's events |
| Dual-secret zero-downtime rotation (`secondary_signing_secret_enc`) | Phase 2 | Test sends events signed with old & new secrets during overlap window; both succeed |
| Retention partition purge job (`7d`/`30d`/`90d`) | Phase 4 | Purge job test drops expired partition/rows cleanly without locking live ingest |

---

## 4. Deployment Topologies

```mermaid
flowchart TD
    subgraph SelfHost["Topology A: Single-Container Self-Host OSS (Docker)"]
        SHBrowser["Browser / CLI"] -->|"HTTP :4521"| SHApp["hookledger Container (Node 24 + Hono + dist/client)"]
        SHApp <-->|"WAL File / Volume"| SHDB[("SQLite /data/hookledger.db or External Postgres")]
        SHApp -->|"Private VPC / LAN Allowed via Opt-In Flag"| SHServices["Internal App Services"]
    end

    subgraph ManagedCloud["Topology B: Managed Multi-Container Production (Fly.io / Cloud)"]
        LB["Anycast TLS Load Balancer"] --> IngestNodes["hookledger-ingest Pool (Stateless, <50ms 202)"]
        LB --> APINodes["hookledger-api & Web UI"]
        LB --> WSNodes["hookledger-ws Tunnel Gateway"]

        IngestNodes --> PGPrimary[("Managed PostgreSQL Primary (RLS + Partitions)")]
        APINodes --> PGPrimary
        WSNodes --> PGPrimary

        Workers["hookledger-worker Pool (SKIP LOCKED + Backoff + Circuit Breaker)"] <--> PGPrimary
        Workers -->|"SSRF-Filtered Egress Proxy"| ExternalApps["Customer Production Webhooks"]
        Workers -->|"Tunnel Dispatch"| WSNodes
        APINodes --> KMS["KMS / Vault Master KEK"]
    end
```

### Environment Variables Matrix

| Variable | Scope | Default / Example |
| :--- | :--- | :--- |
| `PORT` | v0.1 & v1.0 | `4521` (HTTP server port in [src/server/index.ts](../src/server/index.ts)) |
| `HOST` | v0.1 & v1.0 | `127.0.0.1` (`0.0.0.0` in Docker containers) |
| `HOOKLEDGER_DB_PATH` | v0.1 SQLite | `./data/hookledger.db` (see [src/server/db.ts](../src/server/db.ts)) |
| `HOOKLEDGER_SERVER` | v0.1 & v1.0 CLI | `http://127.0.0.1:4521` (see [src/cli.ts](../src/cli.ts)) |
| `DATABASE_URL` | v1.0 Postgres | `postgres://...` *(Planned)* |
| `HOOKLEDGER_MASTER_KEY_V1` | v1.0 Encryption | 32-byte base64 KEK *(Planned)* |
| `HOOKLEDGER_EGRESS_MODE` | v1.0 Security | `strict` (managed cloud) or `permissive` (self-host private VPC) *(Planned)* |
| `HOOKLEDGER_STRIPE_KEY` | v1.0 Billing | Platform Stripe secret for Indie/Scale subscriptions *(Planned)* |

---

## 5. SLIs, SLOs & Operational Runbooks

### Service Level Objectives (Managed Cloud v1.0)

| SLI | Target SLO | Measurement |
| :--- | :--- | :--- |
| **Ingest Availability** | `99.95%` monthly | Non-5xx responses on `POST /ingest/:ingestKey` |
| **Ingest Latency (p95)** | `< 50 ms` | Edge receipt -> Postgres commit -> `202 Accepted` |
| **Worker Dispatch Lag (p95)** | `< 2 s` | `delivery_attempts.created_at - delivery_jobs.next_run_at` when circuit is `closed` |
| **Zero Data Loss** | `0` dropped valid webhooks | Every `202 Accepted` has a durable `webhook_events` + `delivery_jobs` commit |
| **Nightly Drift Audit Freshness** | `< 24 h` | Max age since last successful `drift_audits` run on enabled endpoints |

### Runbook 1: Downstream App Outage & DLQ Surge
1. **Detect**: Alert fires on elevated `delivery_jobs` `dead_letter` count or `endpoints.circuit_state = 'open'`.
2. **Verify**: Inspect sample `delivery_attempts.http_status` and `error_message` (e.g., `503` DB outage vs `404` misconfigured route vs DNS timeout).
3. **Contain**: Confirm per-endpoint circuit breaker is isolating the failing target so healthy tenants' worker threads are unaffected.
4. **Recover**: Once the customer confirms their `/webhooks/*` endpoint is healthy, execute a controlled `POST /api/events/bulk-replay` (throttled to avoid re-crashing their DB), then trigger `POST /api/endpoints/:id/drift-audit` to verify `0` residual drift.

### Runbook 2: Zero-Downtime Provider Signing Secret Rotation
1. Call `POST /api/endpoints/:id/rotate-secret` with `{ newSigningSecret, overlapHours: 24 }`.
2. Current secret moves to `secondary_signing_secret_enc` with `secret_rotation_expires_at = now() + 24h`; new secret becomes `signing_secret_enc`.
3. Update the signing secret in the Stripe/Razorpay dashboard (or update your downstream app handler first if downstream checks Stripe HMAC directly).
4. Monitor `delivery_status = 'rejected_signature'` rate for 15 minutes; once zero events hit the secondary key, expire or clear `secondary_signing_secret_enc`.

### Runbook 3: Master KEK Compromise / Rotation
1. Provision `HOOKLEDGER_MASTER_KEY_V2` in KMS/Secrets Manager and deploy read support for both `V1` and `V2`.
2. Run background re-wrapping job iterating `endpoints` in batches of 500 to re-encrypt `wrappedDek` under `V2` (data `ciphertext` does not even need re-encryption unless rotating DEKs too).
3. Verify zero rows remain with `keyVersion = v1`, then revoke `HOOKLEDGER_MASTER_KEY_V1`.
