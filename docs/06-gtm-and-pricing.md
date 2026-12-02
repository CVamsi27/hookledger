# 06 — Pricing, Unit Economics (COGS), Distribution Loops & Launch Playbook

> **Scope**: Defines HookLedger's flat-rate pricing tiers, bottom-up COGS unit economics proving >85% gross margin, organic OSS/content distribution loops, and a 4-week validation & launch plan.

---

## 1. Flat-Rate Pricing Architecture (No $40–$99 Indie Cliff)

Indie founders and lean SaaS teams actively avoid webhook tools that charge $40–$99/mo the moment a small product crosses an arbitrary event threshold or adds a second environment. HookLedger uses simple, flat-rate workspace tiers paired with an MIT-licensed self-hostable OSS core.

| Feature / Quota | **Free / Self-Host OSS** | **Indie** | **Scale** |
| :--- | :--- | :--- | :--- |
| **Monthly Price** | **$0** | **$12 / month** | **$29 / month** |
| **Deployment Model** | Managed Cloud (Free Tier) **or** Unlimited Self-Host Docker OSS (MIT) | Managed Cloud | Managed Cloud |
| **Webhook Endpoints** | 1 (Hosted) / Unlimited (Self-Host) | **5 endpoints** | **25 endpoints** |
| **Monthly Verified Events** | 1,000 / mo (Hosted) / Unlimited (Self-Host) | **50,000 / mo flat** | **250,000 / mo flat** |
| **Retention Window** | 7 days (Hosted) | **30 days** | **90 days** |
| **Team Seats** | 1 | 1 | **5 seats** |
| **Core Ledger, Raw Replay & Manual Drift Audit** | Included | Included | Included |
| **`hookledger listen` WebSocket Localhost Tunnel** | Planned (Self-Host CLI replay included) | **Included** | **Included** |
| **Nightly Drift Audit + Slack / Discord / Email Alerts** | — | **Included** | **Included** |
| **Direct Provider API Reconciliation (`Stripe rk_live_`, Razorpay, LemonSqueezy)** | — | — | **Included** |
| **Dual-Secret Rotation & Bulk Filtered Replay** | — | — | **Included** |

### Anti-Surprise Burst Policy (Never Drop Revenue Events)
HookLedger **never** rejects or drops valid billing webhooks (`202 Accepted`) if a customer hits a viral launch or retry storm above `50k` / `250k`:
1. Email & Slack warnings fire at **80%** and **100%** of monthly quota.
2. Workspaces automatically receive a **72-hour 2x grace burst** (e.g., up to 100k on Indie or 500k on Scale) with zero overage penalty.
3. Only sustained multi-day overages prompt a 1-click upgrade to the next flat tier (or optional `$5` per 100k extra block on Scale).

---

## 2. Unit Economics & COGS Math (>85% Gross Margin)

Let's validate whether `$12/mo` (50k events) and `$29/mo` (250k events) sustain **>85% gross margin** using conservative managed cloud infrastructure costs (Fly.io / AWS-backed Managed Postgres, stateless worker containers, and Stripe fees).

### Baseline Cost Assumptions (Monthly)
- **Average Event Footprint**:
  - Raw payload (`raw_body`) + HTTP headers (`headers_json`): `~4.0 KB`
  - Normalized columns + indexes + 1.1x `delivery_attempts` rows + `delivery_jobs` + WAL overhead: `~1.5 KB`
  - **Total DB footprint per event**: `~5.5 KB` (`0.0055 MB`)
- **Infrastructure Unit Rates**:
  - Managed Postgres NVMe storage + automated backups: **`$0.15 / GB-month`**
  - Shared Postgres + Worker + Ingest compute amortized across active workloads: **`$0.003 per 1,000 events`** (covers ~2ms CPU per ingest + HTTP forward + nightly audit query)
  - Outbound network egress (forwarding ~4.5 KB/event + replay/snapshot): **`$0.02 / GB`**
  - Payment processing (Stripe): **`2.9% + $0.30`** per invoice (`$0.65` on `$12`, `$1.14` on `$29`)
  - Transactional alerts / emails: **`$0.01 / user-month`**

### Per-User COGS & Gross Margin Breakdown

#### Tier 1: Indie (`$12.00 / mo` — 50,000 events/mo, 30-day retention)

| Cost Component | Typical Active User (30% Quota = 15k events/mo) | Full-Quota Stress Case (100% Quota = 50k events/mo) |
| :--- | :--- | :--- |
| **Storage (30d rolling = 1 mo)** | `15k × 5.5 KB = 82.5 MB` -> `$0.012` | `50k × 5.5 KB = 275 MB` -> `$0.041` |
| **Compute & DB IOPS (Ingest + Worker + Audit)** | `15 × $0.003` -> `$0.045` | `50 × $0.003` -> `$0.150` |
| **Outbound Egress Bandwidth** | `15k × 4.5 KB = 67.5 MB` -> `$0.001` | `50k × 4.5 KB = 225 MB` -> `$0.005` |
| **Alerts & Ops Overhead** | `$0.010` | `$0.020` |
| **Stripe Fee (`2.9% + $0.30`)** | `$0.648` | `$0.648` |
| **Total Monthly COGS** | **`$0.72`** | **`$0.86`** |
| **Gross Profit / User** | **`$11.28`** | **`$11.14`** |
| **Gross Margin %** | **`94.0%`** | **`92.8%`** |

#### Tier 2: Scale (`$29.00 / mo` — 250,000 events/mo, 90-day retention)

| Cost Component | Typical Active User (30% Quota = 75k events/mo) | Full-Quota Stress Case (100% Quota = 250k events/mo) |
| :--- | :--- | :--- |
| **Storage (90d rolling = 3 mo)** | `75k × 3 × 5.5 KB = 1.24 GB` -> `$0.186` | `250k × 3 × 5.5 KB = 4.13 GB` -> `$0.620` |
| **Compute & DB IOPS (+ Daily Stripe `rk_live_` API Sync)** | `(75 × $0.003) + $0.08` -> `$0.305` | `(250 × $0.003) + $0.15` -> `$0.900` |
| **Outbound Egress Bandwidth** | `75k × 4.5 KB = 338 MB` -> `$0.007` | `250k × 4.5 KB = 1.13 GB` -> `$0.023` |
| **Alerts & Ops Overhead** | `$0.020` | `$0.040` |
| **Stripe Fee (`2.9% + $0.30`)** | `$1.141` | `$1.141` |
| **Total Monthly COGS** | **`$1.66`** | **`$2.72`** |
| **Gross Profit / User** | **`$27.34`** | **`$26.28`** |
| **Gross Margin %** | **`94.3%`** | **`90.6%`** |

### Free-Tier Subsidy Sensitivity Check
- Suppose each paid customer subsidizes **10 active Free Cloud accounts** averaging 400 events/mo each (`4,000 events/mo` total free traffic -> `~22 MB` storage + compute = **`~$0.03` per 10 free accounts**).
- Even adding `~$0.05` of free-tier subsidy plus `~$0.30` shared base infrastructure per paid user at 200+ paid accounts, blended **Net Gross Margin stays above `88%–91%`**, comfortably clearing the **>85%** target without ever needing punitive usage-cliff pricing.

---

## 3. Built-in Organic Distribution Loops

Rather than relying on high-CAC paid ads, HookLedger embeds product-led distribution into the developer workflow:

1. **MIT OSS Self-Host Repo + Zero-Signup Interactive Sandbox**:
   - Running `npm install && npm run dev` and clicking **Load Realistic Billing Incident** (`POST /api/demo/seed`) gives any developer an instant visual diagnosis of *Churn Risk* (`paid_missing_access`) and *Revenue Leak* (`canceled_retains_access`) in under 15 seconds.
   - Planned 1-command Docker setup (`docker compose up`) lowers self-hosted adoption friction while driving hosted upgrades when teams want managed `hookledger listen` tunnels, nightly Slack alerts, and 90-day compliance retention.
2. **Copy-Paste Stack Snapshot Recipes (High-Intent Organic Search)**:
   - Publish battle-tested `GET /api/entitlements-snapshot` templates targeting exact searches:
     - *"Next.js App Router + Supabase + Stripe webhook reconciliation"*
     - *"Express + Prisma + Razorpay subscription sync drift"*
     - *"LemonSqueezy webhook retry & entitlement audit"*
   - Each recipe takes <15 lines of code and matches HookLedger's `normalizeSnapshotArray` schema out of the box.
3. **Flagship Technical Deep-Dive Article**:
   - Title: ***"How Dropped Webhooks Cause Silent SaaS Churn & Revenue Leaks (and How to Audit Your Database in 5 Minutes)"***
   - Breaks down real-world failure modes (transient Postgres pool exhaustion, `customer.subscription.deleted` out-of-order races, broken localhost `curl` HMAC tests), shows real SQL/Node snippets, and links directly to the interactive HookLedger sandbox.
   - Distributed across Hacker News (`Show HN`), Dev.to, r/SaaS, r/nextjs, and founder newsletters.
4. **Sanitized Drift Audit Health Reports**:
   - Teams paste a clean summary (`Checked 1,420 customers — 4 churn risks healed, 7 revenue leaks plugged = $343/mo recovered`) in `#engineering` and `#revenue`, demonstrating instant ROI for `$12/mo`.

---

## 4. 4-Week Validation Plan & Launch KPIs

| Week | Focus & Concrete Actions | Primary Output |
| :--- | :--- | :--- |
| **Week 1: OSS Sandbox & Stack Recipes** | Finalize Phase 1 hardening (`delivery_jobs`, unique dedupe, SSRF/encryption); publish Next.js/Supabase + Stripe and Express/Prisma + Razorpay snapshot recipes; interview 10 SaaS founders/engineers about past billing webhook outages. | 10 discovery notes; 2 tested framework recipes; Phase 1 verified |
| **Week 2: Content Launch & Developer Pull** | Publish *"How Dropped Webhooks Cause Silent SaaS Churn & Revenue Leaks"* + `Show HN` / Twitter / IndieHackers / Reddit launch pointing to the repo & interactive demo. | 150+ GitHub stars; 50+ sandbox runs; feedback from live webhook logs |
| **Week 3: Design Partner Cohort (Managed Beta)** | Onboard 15–25 beta teams (Phase 2 monotonic ordering + Stripe `rk_live_` sync) running nightly drift audits against real staging/production databases; document anonymized revenue-leak recovery case studies. | 10+ active daily endpoints; >=3 documented drift incidents healed |
| **Week 4: v1.0 Public Launch (`$12` Indie / `$29` Scale)** | Ship Phase 3 (`hookledger listen` WSS tunnel, Slack/Discord drift alerts, Stripe self-serve billing); convert beta cohort and announce GA. | First 15–30 paying subscribers; verified `<50ms` ingest p95 and >85% gross margin |

### Launch KPIs & Decision Thresholds

| Metric | Week 4 Success Target | Diagnostic / Pivot Signal |
| :--- | :--- | :--- |
| **Time to First Drift Audit** | `< 10 minutes` from landing to first snapshot diff | If >15m, simplify snapshot SDK middleware & add direct DB read-only connector option |
| **Active Weekly Auditing Endpoints** | `>= 25` production or staging endpoints | If teams only inspect logs without connecting `snapshotUrl`, emphasize one-line Stripe `rk_live_` audit without requiring `snapshotUrl` first |
| **Real Drift Incidents Caught** | `>= 30%` of audited SaaS DBs uncover >=1 drifted customer | Validates core value proposition and generates high-converting ROI case studies |
| **Free-to-Paid Conversion (Active Endpoints)** | `>= 10%` upgrading to `$12` Indie or `$29` Scale | Validates willingness to pay for nightly alerts, `hookledger listen`, and Stripe `rk_live_` reconciliation |
| **Net Gross Margin** | `>= 85%` across active paid accounts | Enforced via monthly partition TTLs and `1 MiB` payload limits |
