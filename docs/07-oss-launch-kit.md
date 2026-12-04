# HookLedger OSS Launch Kit (`v1.0.0`)

Ready-to-use launch copy grounded in HookLedger's shipped `v1.0.0` features and UI screenshots ([entitlement-drift.png](./assets/entitlement-drift.png), [webhook-inbox.png](./assets/webhook-inbox.png)).

---

## Pre-Launch Checklist (Before Posting)

1. Push latest `main` with passing GitHub Actions CI (`typecheck` + 38 tests across 11 suites + `vite build`) and publish the [`v1.0.0` GitHub Release](https://github.com/CVamsi27/hookledger/releases/tag/v1.0.0).
2. Verify `docker compose up` boots cleanly on a Linux box / VPS and exposes a live demo link (or attach a short screen capture of **Load Realistic Billing Incident** -> **Entitlement Drift** -> **Replay & Heal** / **Replay via Tunnel**).
3. Double-check GitHub repo description, MIT license, and topics (`stripe`, `razorpay`, `lemonsqueezy`, `paddle`, `webhooks`, `reconciliation`, `self-hosted`).

---

## 1. Hacker News (`Show HN`)

### Title Options (Pick One)
- `Show HN: HookLedger v1.0 – Open-source billing webhook ledger, WS tunnel, and drift auditor`
- `Show HN: HookLedger – Catch Stripe/Razorpay webhook drops causing SaaS churn & revenue leaks`

### First Comment (Technical, Direct, No Hype)
> Hi HN — I built **HookLedger** (`v1.0.0`, `MIT`, Node 24 + Hono + React + `node:sqlite`) because webhook proxies forward payloads well, yet SaaS apps still quietly drift out of sync with billing state.
>
> Two specific failures happen constantly in small SaaS backends:
> 1. **Silent Churn Risk (`paid_missing_access`)**: customer pays, webhook hits a transient 500/timeout during deploy or DB pool exhaustion, billing thinks they're Pro, app keeps them on Free.
> 2. **Silent Revenue Leak (`canceled_retains_access`)**: customer cancels or an older webhook arrives out of order after a newer one, and your DB leaves paid access active indefinitely.
>
> **How HookLedger (`v1.0.0`) differs from general webhook queues:**
> - Verifies raw-byte HMAC signatures (`timingSafeEqual`, before JSON parsing) for Stripe, Razorpay, LemonSqueezy, Paddle (`Paddle-Signature` ts+h1), and Generic payloads, with 24h dual-secret rotation and `1 MiB` ingest caps.
> - Enforces monotonic ordering using `COALESCE(provider_created_at, created_at)` so delayed older webhooks never overwrite newer entitlement state.
> - Compares derived billing truth (or direct read-only Stripe/Razorpay/LemonSqueezy API pagination in `hybrid` mode) against a read-only `/api/entitlements-snapshot` JSON endpoint in your app, flagging churn risks, revenue leaks, and plan mismatches — with **Replay & Heal**, bulk filtered replay (up to 500 `failed`/`dead_letter` events with staggering), and automated interval drift audits.
> - Ships a zero-dependency RFC-6455 WebSocket CLI tunnel (`hookledger listen <endpointId> --to http://localhost:...`) to stream exact raw signed payloads + headers behind NAT, plus encrypted **Slack**, **Discord**, **HMAC-signed Webhook**, and **Email** alerts on drift or Dead Letter Queue exhaustion and configurable retention purge.
> - Zero external dependencies for self-hosting: runs in 1 Docker container backed by built-in `node:sqlite` WAL (`HOOKLEDGER_AUTH_MODE=none` for solo quickstart, or magic-link/API keys + AES-256-GCM encrypted secrets + `strict` DNS-validated SSRF egress checks when shared).
>
> Happy caveat upfront: `migrations/001_phase1.sql`, `002_phase2_auth_and_monotonic.sql`, and `003_phase3_tunnels_alerts_bulk.sql` ship PostgreSQL + `FORCE ROW LEVEL SECURITY` DDL for multi-tenant deployments, while the bundled runtime executes against built-in `node:sqlite` so anyone can boot it with `docker compose up` or `npm run dev` and click **Load Realistic Billing Incident** in 15 seconds.
>
> Repo: https://github.com/CVamsi27/hookledger
> Release (`v1.0.0`): https://github.com/CVamsi27/hookledger/releases/tag/v1.0.0
> Would love feedback from anyone who has wrestled with Stripe/Razorpay webhook races or entitlement drift in production.

---

## 2. Reddit Posts

### `r/selfhosted`
- **Title:** `HookLedger v1.0: Self-hosted billing webhook ledger, WebSocket localhost tunnel, drift alerts & entitlement auditor (Stripe/Razorpay/LemonSqueezy/Paddle)`
- **Body Highlights:**
  - Emphasize 1-command `docker compose up` with zero external Redis/Postgres/RabbitMQ required (`node:sqlite` persistent volume on `/app/data`) plus shipped PostgreSQL RLS migrations `001`–`003`.
  - Highlight `v1.0.0` ops features: `hookledger listen` WebSocket tunnel behind NAT, automated scheduled drift audits, encrypted Slack/Discord/Webhook/Email drift & DLQ alerts, staggered bulk replay (`failed` / `dead_letter`), and retention purge.
  - Attach `docs/assets/entitlement-drift.png` and `docs/assets/webhook-inbox.png`.
  - Call out AES-256-GCM envelope encryption, `HOOKLEDGER_EGRESS_MODE=strict` SSRF protection, `HOOKLEDGER_AUTH_MODE=required|none`, and built-in **Load Realistic Billing Incident** sandbox.

### `r/nextjs` & `r/SaaS`
- **Title:** `I kept getting ghost billing bugs from missed/out-of-order Stripe & Razorpay webhooks, so I built HookLedger v1.0 (MIT) + a Next.js snapshot recipe`
- **Body Highlights:**
  - Lead with the pain point: out-of-order `invoice.payment_succeeded` vs `customer.subscription.deleted`, localhost replay failing HMAC raw-body verification behind NAT, and canceled users staying on Pro until alerted.
  - Show `hookledger listen` streaming exact raw-byte signed events to `localhost`, automated drift schedules + Slack/Discord/Email DLQ alerts, and bulk replay up to 500 failed/DLQ events.
  - Link directly to [`examples/nextjs-supabase-stripe/route.ts`](../examples/nextjs-supabase-stripe/route.ts) so developers see how tiny the integration is (~65 lines total, zero vendor lock-in).
  - Include the screenshot showing `Churn Risk`, `Revenue Leak`, and 1-click **Replay & Heal**.

---

## 3. X / Twitter Launch Thread (5 Posts, Each <= 280 Raw Characters)

1. **Hook + Visual** — *Attach `docs/assets/entitlement-drift.png`*:
   > Billing webhooks rarely fail loudly.
   >
   > One 503 during a deploy leaves a paying customer locked out, or a canceled user on Pro for months.
   >
   > I open-sourced HookLedger v1.0 (MIT): a self-hosted webhook ledger, WS tunnel & drift auditor.
   > https://github.com/CVamsi27/hookledger

2. **Multi-Provider + Monotonic Ordering + Alerts**:
   > Most proxies just store JSON blobs.
   >
   > HookLedger verifies raw-byte signatures (Stripe, Razorpay, LemonSqueezy, Paddle), orders events monotonically by provider timestamp, and sends Slack, Discord, Webhook, or Email alerts on drift or Dead Letter Queue exhaustion.

3. **WebSocket CLI Tunnel, Direct Sync & Bulk Replay** — *Attach `docs/assets/webhook-inbox.png`*:
   > Missed webhooks before installing, or debugging behind NAT?
   >
   > - Direct read-only API sync merges with your ledger
   > - `hookledger listen` streams raw signed payloads to localhost over WebSocket
   > - Bulk replay requeues up to 500 failed/DLQ events + 1-click Replay & Heal

4. **Drop-in Stack Recipes**:
   > You don't need to rewrite billing code to audit your DB.
   >
   > Drop one read-only `/api/entitlements-snapshot` handler into Next.js + Supabase, Express + Prisma, or LemonSqueezy and catch paid_missing_access, canceled_retains_access & plan_mismatch in 5 minutes.

5. **15-Second Try-It CTA**:
   > Single Docker container backed by node:sqlite (or Postgres RLS migrations 001-003):
   >
   > `docker compose up` -> Load Realistic Billing Incident -> scheduled drift audits + retention purge.
   >
   > Release: https://github.com/CVamsi27/hookledger/releases/tag/v1.0.0

---

## 4. Technical Blog Post Outline (Dev.to / Hashnode / Personal Blog)

**Title:** *How Dropped Billing Webhooks Cause Silent SaaS Churn & Revenue Leaks (and How to Audit Your DB in 5 Minutes)*

1. **The Silent Bug Every SaaS Hits Eventually:** Why HTTP 500s during migrations and out-of-order webhook retries create zombie Pro accounts and angry paying users.
2. **Why `curl` Replay & Naive Handlers Break:** Raw-body HMAC verification (`Stripe-Signature`, `Paddle-Signature`), replay timestamp windows, NAT localhost tunnels (`hookledger listen`), and non-monotonic upsert overwrites.
3. **The Reconciliation Fix:** Monotonic timestamp reduction (`COALESCE(provider_created_at, created_at)`) + combining webhook ledgers with read-only provider API syncs (`hybrid` diff) + scheduled drift alerts.
4. **5-Minute Open-Source Audit:** Drop-in `/api/entitlements-snapshot` snippet + running HookLedger locally against a simulated failed incident (`POST /api/demo/seed`).

---

## 5. Directories & Developer Newsletters

Submit once README screenshots + `docker compose up` are live:
- `awesome-selfhosted` (category: *Software Development -> Testing / Monitoring* or *Webhook / E-commerce tools*)
- **Console.dev** (developer tools digest — pitch the entitlement drift reconciler + MIT single-container setup)
- **Selfh.st** weekly directory
- **TLDR Dev** / **Bytes.dev** (submit the flagship technical blog post, not just a bare repo link)
