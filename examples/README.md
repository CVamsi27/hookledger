# Entitlement Snapshot Examples

HookLedger's Drift Auditor compares your billing provider's ground truth (derived from your monotonic webhook ledger and/or read-only direct provider API sync) against what your application database currently grants each customer.

To enable automatic drift checks, expose **one read-only JSON endpoint** in your app (`snapshotUrl`), secured by a shared Bearer token (`snapshotAuthToken`, stored encrypted at rest by HookLedger using AES-256-GCM).

---

## Response JSON Contract

HookLedger sends:

```http
GET https://yourapp.com/api/entitlements-snapshot
Accept: application/json
Authorization: Bearer <snapshotAuthToken>
```

Your endpoint returns HTTP `200` with JSON matching:

```json
{
  "entitlements": [
    {
      "customerId": "cus_Q9x1A",
      "customerEmail": "founder@acme.dev",
      "planId": "pro",
      "status": "active"
    },
    {
      "customerId": "cus_R2m8B",
      "customerEmail": "ops@beta.io",
      "planId": "free",
      "status": "canceled"
    }
  ]
}
```

### Field Reference

| Field | Type | Description |
| :--- | :--- | :--- |
| `customerId` | `string` (required) | Billing provider customer identifier (e.g. Stripe `cus_...`, Razorpay `cust_...` or `sub_...`, LemonSqueezy customer ID). Must match the `customerId` extracted from webhooks / provider sync. |
| `customerEmail` | `string \| null` | Customer email address for human-readable drift reports (optional). |
| `planId` | `string \| null` | Your app's active plan slug/ID (e.g. `pro`, `team`, `enterprise`, `free`, or `null`). Should align with the normalized `planId` from billing metadata/plan codes. |
| `status` | `string` | Normalized subscription status in your app: `active`, `trialing`, `past_due`, `canceled`, `unpaid`, or `free`. |

---

## Recipes Included

- **[Next.js App Router + Supabase + Stripe](./nextjs-supabase-stripe/route.ts)** — Edge/Node `GET` route handler querying a Supabase `subscriptions` table.
- **[Express + Prisma + Razorpay](./express-prisma-razorpay/entitlements-snapshot.ts)** — Express router querying Prisma for Razorpay customer entitlements.
- **[LemonSqueezy (Web Fetch Handler)](./lemonsqueezy-snapshot/handler.ts)** — Framework-agnostic Web `Request`/`Response` handler compatible with Hono, Cloudflare Workers, Remix, and SvelteKit.

---

## Wire It Up & Verify

1. Copy the recipe matching your stack into your app and set:
   ```bash
   HOOKLEDGER_SNAPSHOT_TOKEN="$(openssl rand -hex 32)"
   ```
2. Verify the endpoint locally with `curl`:
   ```bash
   curl -fsS http://localhost:3000/api/entitlements-snapshot \
     -H "Authorization: Bearer $HOOKLEDGER_SNAPSHOT_TOKEN"
   ```
3. In HookLedger (**Endpoints** -> **Edit / Attach Provider Key** or endpoint creation), set:
   - **App Snapshot URL**: `https://yourapp.com/api/entitlements-snapshot`
   - **Snapshot Auth Token**: your `HOOKLEDGER_SNAPSHOT_TOKEN`
4. Open **Entitlement Drift** and click **Run Drift Audit** (or **Sync Provider API** for `hybrid` reconciliation).
