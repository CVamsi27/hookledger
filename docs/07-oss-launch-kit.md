# HookLedger OSS Launch Kit (`v0.5`)

Ready-to-use launch copy grounded in HookLedger's shipped features (`v0.5.0`) and UI screenshots ([entitlement-drift.png](./assets/entitlement-drift.png), [webhook-inbox.png](./assets/webhook-inbox.png)).

---

## Pre-Launch Checklist (Before Posting)

1. Push latest `main` with passing GitHub Actions CI (`typecheck` + 33 tests + `vite build`).
2. Verify `docker compose up` boots cleanly on a Linux box / VPS and exposes a live demo link (or attach the 30-second GIF of **Load Realistic Billing Incident** -> **Entitlement Drift** -> **Replay & Heal**).
3. Double-check GitHub repo description, MIT license, and topics (`stripe`, `razorpay`, `lemonsqueezy`, `paddle`, `webhooks`, `reconciliation`, `self-hosted`).

---

## 1. Hacker News (`Show HN`)

### Title Options (Pick One)
- `Show HN: HookLedger – Open-source billing webhook ledger and entitlement drift auditor`
- `Show HN: HookLedger – Audit Stripe/Razorpay webhook drops causing SaaS churn & revenue leaks`

### First Comment (Technical, Direct, No Hype)
> Hi HN — I built **HookLedger** (`MIT`, Node 24 + Hono + React + `node:sqlite`) because webhook proxies forward payloads well, yet SaaS apps still quietly drift out of sync with billing state.
>
> Two specific failures happen constantly in small SaaS backends:
> 1. **Silent Churn Risk (`paid_missing_access`)**: customer pays, webhook hits a transient 500/timeout during deploy or DB pool exhaustion, billing thinks they're Pro, app keeps them on Free.
> 2. **Silent Revenue Leak (`canceled_retains_access`)**: customer cancels or an older webhook arrives out of order after a newer one, and your DB leaves paid access active indefinitely.
>
> **How HookLedger differs from general webhook queues:**
> - Verifies raw-byte HMAC signatures (`timingSafeEqual`, before JSON parsing) for Stripe, Razorpay, LemonSqueezy, Paddle (`Paddle-Signature` ts+h1), and Generic payloads, with 24h dual-secret rotation and `1 MiB` ingest caps.
> - Enforces monotonic ordering using `COALESCE(provider_created_at, created_at)` so delayed older webhooks never overwrite newer entitlement state.
> - Compares derived billing truth (or direct read-only Stripe/Razorpay/LemonSqueezy API pagination in `hybrid` mode) against a read-only `/api/entitlements-snapshot` JSON endpoint in your app, flagging churn risks, revenue leaks, and plan mismatches — with **Replay & Heal** to replay the exact raw payload + signature and re-audit.
> - Zero external dependencies for self-hosting: runs in 1 Docker container backed by built-in `node:sqlite` WAL (`HOOKLEDGER_AUTH_MODE=none` for solo quickstart, or magic-link/API keys + AES-256-GCM encrypted secrets + `strict` DNS-validated SSRF egress checks when shared).
>
> Happy caveat upfront: `migrations/001_phase1.sql` and `002_phase2_auth_and_monotonic.sql` ship PostgreSQL + RLS DDL for multi-tenant deployments, while the bundled runtime executes against built-in `node:sqlite` so anyone can boot it with `docker compose up` or `npm run dev` and click **Load Realistic Billing Incident** in 15 seconds.
>
> Repo: https://github.com/CVamsi27/hookledger
> Would love feedback from anyone who has wrestled with Stripe/Razorpay webhook races or entitlement drift in production.

---

## 2. Reddit Posts

### `r/selfhosted`
- **Title:** `HookLedger: Self-hosted billing webhook inbox, replay proxy & entitlement drift auditor (Stripe/Razorpay/LemonSqueezy/Paddle, single Docker container)`
- **Body Highlights:**
  - Emphasize 1-command `docker compose up` with zero external Redis/Postgres/RabbitMQ required (`node:sqlite` persistent volume on `/app/data`).
  - Attach `docs/assets/entitlement-drift.png` and `docs/assets/webhook-inbox.png`.
  - Call out AES-256-GCM envelope encryption, `HOOKLEDGER_EGRESS_MODE=strict` SSRF protection, `HOOKLEDGER_AUTH_MODE=required|none`, and built-in **Load Realistic Billing Incident** sandbox.

### `r/nextjs` & `r/SaaS`
- **Title:** `I kept getting ghost billing bugs from missed/out-of-order Stripe & Razorpay webhooks, so I open-sourced HookLedger + a 15-line Next.js snapshot recipe`
- **Body Highlights:**
  - Lead with the pain point: out-of-order `invoice.payment_succeeded` vs `customer.subscription.deleted`, localhost replay failing HMAC raw-body verification, and canceled users staying on Pro for months.
  - Link directly to [`examples/nextjs-supabase-stripe/route.ts`](../examples/nextjs-supabase-stripe/route.ts) so developers see how tiny the integration is (~65 lines total, zero vendor lock-in).
  - Include the screenshot showing `Churn Risk`, `Revenue Leak`, and 1-click **Replay & Heal**.

---

## 3. X / Twitter Launch Thread (5 Posts)

1. **Hook + Visual:**
   > Billing webhooks rarely fail loudly.
   > They fail as one 503 during a deploy—leaving a paying user locked out, or a canceled customer on Pro for months.
   > I open-sourced **HookLedger** (MIT): a self-hosted billing webhook ledger, raw-byte replay proxy, and entitlement drift auditor.
   > `[Attach docs/assets/entitlement-drift.png]`

2. **Multi-Provider + Monotonic Ordering:**
   > Most webhook tools just store JSON blobs.
   > HookLedger verifies native signatures (`Stripe`, `Razorpay`, `LemonSqueezy`, `Paddle`, `Generic`), orders state monotonically by provider event timestamp (so late webhooks never clobber newer upgrades), and flags:
   > - `paid_missing_access` (Churn Risk)
   > - `canceled_retains_access` (Revenue Leak)
   > - `plan_mismatch`

3. **Direct API Sync + Replay & Heal:**
   > Already missed webhooks before installing?
   > HookLedger's `hybrid` mode paginates read-only subscriptions straight from Stripe (`rk_live_`), Razorpay, or LemonSqueezy, merges them with your ledger, diffs against your app DB snapshot, and lets you **Replay & Heal** in 1 click (or from CI/CLI with `--api-key hl_key_...`).
   > `[Attach docs/assets/webhook-inbox.png]`

4. **Drop-in Stack Recipes:**
   > You don't have to rewrite billing code to audit your DB.
   > Drop a read-only `/api/entitlements-snapshot` handler into your app (`examples/` includes Next.js + Supabase + Stripe, Express + Prisma + Razorpay, and LemonSqueezy Web Fetch) and run an audit in 5 minutes.

5. **15-Second Try-It CTA:**
   > Zero Redis, zero external Postgres needed to try locally:
   > `docker compose up` (or `npm install && npm run dev`) -> click **Load Realistic Billing Incident** -> inspect failures, run drift audit, click **Replay & Heal**.
   > MIT Repo: https://github.com/CVamsi27/hookledger

---

## 4. Technical Blog Post Outline (Dev.to / Hashnode / Personal Blog)

**Title:** *How Dropped Billing Webhooks Cause Silent SaaS Churn & Revenue Leaks (and How to Audit Your DB in 5 Minutes)*

1. **The Silent Bug Every SaaS Hits Eventually:** Why HTTP 500s during migrations and out-of-order webhook retries create zombie Pro accounts and angry paying users.
2. **Why `curl` Replay & Naive Handlers Break:** Raw-body HMAC verification (`Stripe-Signature`, `Paddle-Signature`), replay timestamp windows, and non-monotonic upsert overwrites.
3. **The Reconciliation Fix:** Monotonic timestamp reduction (`COALESCE(provider_created_at, created_at)`) + combining webhook ledgers with read-only provider API syncs (`hybrid` diff).
4. **5-Minute Open-Source Audit:** Drop-in `/api/entitlements-snapshot` snippet + running HookLedger locally against a simulated failed incident (`POST /api/demo/seed`).

---

## 5. Directories & Developer Newsletters

Submit once README screenshots + `docker compose up` are live:
- `awesome-selfhosted` (category: *Software Development -> Testing / Monitoring* or *Webhook / E-commerce tools*)
- **Console.dev** (developer tools digest — pitch the entitlement drift reconciler + MIT single-container setup)
- **Selfh.st** weekly directory
- **TLDR Dev** / **Bytes.dev** (submit the flagship technical blog post, not just a bare repo link)
