import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createApp } from "../src/server/app.ts";
import { createDatabase, getEndpointById, getEndpointProviderApiKey } from "../src/server/db.ts";
import { buildProviderPayload, signPayload } from "../src/server/providers.ts";
import { mergeProviderApiAndLedger } from "../src/server/reconciler.ts";
import {
  fetchLemonSqueezySubscriptions,
  fetchProviderSubscriptions,
  fetchRazorpaySubscriptions,
  fetchStripeSubscriptions,
  UnsupportedProviderSyncError,
} from "../src/server/sync/index.ts";
import type {
  DriftAuditRecord,
  EndpointPublicView,
  ProviderEntitlement,
} from "../src/shared/types.ts";

async function authenticateCookie(
  app: ReturnType<typeof createApp>,
  email: string,
): Promise<string> {
  const reqRes = await app.request("http://localhost/api/auth/request-link", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  const { devToken } = (await reqRes.json()) as { devToken: string };
  const verifyRes = await app.request("http://localhost/api/auth/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: devToken }),
  });
  return (verifyRes.headers.get("set-cookie") ?? "").split(";")[0];
}

describe("Phase 2 Direct Provider API Sync & Hybrid Reconciliation", () => {
  it("paginates Stripe subscriptions with has_more + starting_after and expanded customer", async () => {
    const requestedUrls: string[] = [];
    const seenAuthHeaders: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      requestedUrls.push(url);
      const headers = new Headers(init?.headers);
      seenAuthHeaders.push(headers.get("authorization") ?? "");

      if (!url.includes("starting_after=")) {
        return new Response(
          JSON.stringify({
            has_more: true,
            data: [
              {
                id: "sub_stripe_1",
                status: "active",
                created: 1_750_000_100,
                current_period_start: 1_750_000_200,
                customer: { id: "cus_preinstall_1", email: "pre1@acme.io" },
                items: { data: [{ price: { lookup_key: "pro_monthly", id: "price_1" } }] },
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      assert.match(url, /starting_after=sub_stripe_1/);
      return new Response(
        JSON.stringify({
          has_more: false,
          data: [
            {
              id: "sub_stripe_2",
              status: "canceled",
              created: 1_750_000_050,
              canceled_at: 1_750_000_500,
              customer: { id: "cus_preinstall_2", email: "pre2@acme.io" },
              metadata: { plan_id: "team_annual" },
              items: { data: [{ price: { id: "price_team" } }] },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const records = await fetchStripeSubscriptions("rk_live_test_1234", {
      fetcher: mockFetch,
    });

    assert.equal(requestedUrls.length, 2);
    assert.match(requestedUrls[0], /status=all/);
    assert.match(requestedUrls[0], /limit=100/);
    assert.match(requestedUrls[0], /expand\[\]=data\.customer/);
    assert.deepEqual(seenAuthHeaders, [
      "Bearer rk_live_test_1234",
      "Bearer rk_live_test_1234",
    ]);

    assert.equal(records.length, 2);
    assert.deepEqual(records[0], {
      customerId: "cus_preinstall_1",
      customerEmail: "pre1@acme.io",
      planId: "pro_monthly",
      billingStatus: "active",
      providerUpdatedAt: new Date(1_750_000_200 * 1000).toISOString(),
      latestEventId: null,
    });
    assert.deepEqual(records[1], {
      customerId: "cus_preinstall_2",
      customerEmail: "pre2@acme.io",
      planId: "team_annual",
      billingStatus: "canceled",
      providerUpdatedAt: new Date(1_750_000_500 * 1000).toISOString(),
      latestEventId: null,
    });
  });

  it("paginates Razorpay subscriptions with Basic auth using skip/count", async () => {
    const requestedUrls: string[] = [];
    const seenAuthHeaders: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      requestedUrls.push(url);
      seenAuthHeaders.push(new Headers(init?.headers).get("authorization") ?? "");

      if (url.includes("skip=0")) {
        const page1Items = Array.from({ length: 100 }, (_, i) => ({
          id: `sub_rzp_${i}`,
          customer_id: `cus_rzp_${i}`,
          plan_id: "plan_pro",
          status: "active",
          created_at: 1_750_000_000 + i,
          notes: {
            customer_email: `user${i}@razorpay.in`,
            plan_id: "pro_inr",
          },
        }));
        return new Response(JSON.stringify({ items: page1Items }), { status: 200 });
      }

      assert.match(url, /skip=100/);
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "sub_rzp_last",
              customer_id: "cus_rzp_last",
              plan_id: "plan_scale",
              status: "cancelled",
              ended_at: 1_750_001_000,
              notes: { email: "last@razorpay.in", plan_id: "scale_inr" },
            },
          ],
        }),
        { status: 200 },
      );
    };

    const records = await fetchRazorpaySubscriptions("rzp_live_id:rzp_live_secret", {
      fetcher: mockFetch,
    });

    assert.equal(requestedUrls.length, 2);
    const expectedBasic = `Basic ${Buffer.from("rzp_live_id:rzp_live_secret", "utf8").toString("base64")}`;
    assert.deepEqual(seenAuthHeaders, [expectedBasic, expectedBasic]);
    assert.equal(records.length, 101);
    assert.equal(records[100].customerId, "cus_rzp_last");
    assert.equal(records[100].customerEmail, "last@razorpay.in");
    assert.equal(records[100].planId, "scale_inr");
    assert.equal(records[100].billingStatus, "canceled");
    assert.equal(records[100].latestEventId, null);

    // Also supports { keyId, keySecret } object
    const singlePage = await fetchRazorpaySubscriptions(
      { keyId: "k1", keySecret: "s1" },
      {
        fetcher: async (_u, init) => {
          assert.equal(
            new Headers(init?.headers).get("authorization"),
            `Basic ${Buffer.from("k1:s1", "utf8").toString("base64")}`,
          );
          return new Response(JSON.stringify({ items: [] }), { status: 200 });
        },
      },
    );
    assert.deepEqual(singlePage, []);
  });

  it("paginates LemonSqueezy subscriptions following links.next", async () => {
    const requestedUrls: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      requestedUrls.push(url);
      const headers = new Headers(init?.headers);
      assert.equal(headers.get("authorization"), "Bearer ls_tok_123");
      assert.equal(headers.get("accept"), "application/vnd.api+json");

      if (url.includes("page[number]=1")) {
        return new Response(
          JSON.stringify({
            data: [
              {
                id: "10",
                type: "subscriptions",
                attributes: {
                  customer_id: 9001,
                  user_email: "indie1@app.dev",
                  variant_name: "pro_monthly",
                  status: "on_trial",
                  updated_at: "2026-10-01T10:00:00.000Z",
                },
              },
            ],
            links: {
              next: "https://api.lemonsqueezy.com/v1/subscriptions?page[size]=100&page[number]=2",
            },
          }),
          { status: 200 },
        );
      }

      return new Response(
        JSON.stringify({
          data: [
            {
              id: "11",
              type: "subscriptions",
              attributes: {
                customer_id: 9002,
                user_email: "indie2@app.dev",
                variant_name: "team_annual",
                status: "cancelled",
                updated_at: "2026-10-02T10:00:00.000Z",
              },
            },
          ],
          links: { next: null },
        }),
        { status: 200 },
      );
    };

    const records = await fetchLemonSqueezySubscriptions("ls_tok_123", {
      fetcher: mockFetch,
    });

    assert.equal(requestedUrls.length, 2);
    assert.deepEqual(records, [
      {
        customerId: "9001",
        customerEmail: "indie1@app.dev",
        planId: "pro_monthly",
        billingStatus: "trialing",
        providerUpdatedAt: "2026-10-01T10:00:00.000Z",
        latestEventId: null,
      },
      {
        customerId: "9002",
        customerEmail: "indie2@app.dev",
        planId: "team_annual",
        billingStatus: "canceled",
        providerUpdatedAt: "2026-10-02T10:00:00.000Z",
        latestEventId: null,
      },
    ]);
  });

  it("throws UnsupportedProviderSyncError for generic and paddle in fetchProviderSubscriptions", async () => {
    await assert.rejects(
      () => fetchProviderSubscriptions("paddle", "pdl_key"),
      UnsupportedProviderSyncError,
    );
    await assert.rejects(
      () => fetchProviderSubscriptions("generic", "gen_key"),
      UnsupportedProviderSyncError,
    );
  });

  it("merges direct provider API records with webhook ledger monotonically via mergeProviderApiAndLedger", () => {
    const apiRecords: ProviderEntitlement[] = [
      {
        customerId: "cus_preinstall",
        customerEmail: "pre@acme.io",
        planId: "pro_monthly",
        billingStatus: "active",
        providerUpdatedAt: "2026-11-01T00:00:00.000Z",
        latestEventId: null,
      },
      {
        customerId: "cus_webhook_newer",
        customerEmail: "newer@acme.io",
        planId: "pro_monthly",
        billingStatus: "active",
        providerUpdatedAt: "2026-11-10T00:00:00.000Z",
        latestEventId: null,
      },
      {
        customerId: "cus_api_newer",
        customerEmail: "apinewer@acme.io",
        planId: "team_annual",
        billingStatus: "canceled",
        providerUpdatedAt: "2026-11-12T00:00:00.000Z",
        latestEventId: null,
      },
    ];

    const ledgerRecords: ProviderEntitlement[] = [
      {
        customerId: "cus_webhook_newer",
        customerEmail: "newer@acme.io",
        planId: "team_annual",
        billingStatus: "canceled",
        latestEventId: "evt_wh_newer",
      },
      {
        customerId: "cus_api_newer",
        customerEmail: "apinewer@acme.io",
        planId: "pro_monthly",
        billingStatus: "active",
        latestEventId: "evt_wh_older",
      },
    ];

    const eventTimestampById = new Map<string, string>([
      ["evt_wh_newer", "2026-11-15T00:00:00.000Z"],
      ["evt_wh_older", "2026-11-05T00:00:00.000Z"],
    ]);

    const merged = mergeProviderApiAndLedger(apiRecords, ledgerRecords, eventTimestampById);
    const byCustomer = new Map(merged.map((m) => [m.customerId, m]));

    // Pre-install customer discovered with 0 ledger events
    assert.deepEqual(byCustomer.get("cus_preinstall"), {
      customerId: "cus_preinstall",
      customerEmail: "pre@acme.io",
      planId: "pro_monthly",
      billingStatus: "active",
      latestEventId: null,
      providerUpdatedAt: "2026-11-01T00:00:00.000Z",
    });

    // Newer webhook overrides older API state
    assert.deepEqual(byCustomer.get("cus_webhook_newer"), {
      customerId: "cus_webhook_newer",
      customerEmail: "newer@acme.io",
      planId: "team_annual",
      billingStatus: "canceled",
      latestEventId: "evt_wh_newer",
      providerUpdatedAt: "2026-11-15T00:00:00.000Z",
    });

    // Newer API state wins and attaches latestEventId from ledger
    assert.deepEqual(byCustomer.get("cus_api_newer"), {
      customerId: "cus_api_newer",
      customerEmail: "apinewer@acme.io",
      planId: "team_annual",
      billingStatus: "canceled",
      latestEventId: "evt_wh_older",
      providerUpdatedAt: "2026-11-12T00:00:00.000Z",
    });
  });

  it("supports PATCH /api/endpoints/:id with encrypted providerApiKey and POST /api/endpoints/:id/provider-sync end-to-end", async () => {
    const db = createDatabase(":memory:");
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

      if (url.startsWith("https://api.stripe.com/v1/subscriptions")) {
        return new Response(
          JSON.stringify({
            has_more: false,
            data: [
              {
                id: "sub_pre",
                status: "active",
                created: 1_750_000_000,
                customer: { id: "cus_preinstall_01", email: "preinstall@saas.io" },
                items: { data: [{ price: { lookup_key: "pro_monthly" } }] },
              },
              {
                id: "sub_wh",
                status: "active",
                created: 1_750_000_000,
                customer: { id: "cus_ledger_02", email: "ledger@saas.io" },
                items: { data: [{ price: { lookup_key: "pro_monthly" } }] },
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url === "https://app.example.com/api/entitlements") {
        return new Response(
          JSON.stringify({
            entitlements: [
              // cus_preinstall_01 is missing from app snapshot -> paid_missing_access!
              {
                customerId: "cus_ledger_02",
                customerEmail: "ledger@saas.io",
                planId: "pro_monthly",
                status: "active", // Webhook says canceled at newer timestamp -> canceled_retains_access!
              },
              {
                customerId: "cus_orphan_03",
                customerEmail: "orphan@saas.io",
                planId: "team_annual",
                status: "active", // Active in app with no Stripe sub -> canceled_retains_access!
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const app = createApp({ db, fetcher: mockFetch, authMode: "required" });

    try {
      const cookie = await authenticateCookie(app, "sync-owner@acme.io");

      const createRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          name: "Stripe Sync Endpoint",
          provider: "stripe",
          targetUrl: "https://app.example.com/webhooks/stripe",
          snapshotUrl: "https://app.example.com/api/entitlements",
        }),
      });
      assert.equal(createRes.status, 201);
      const { endpoint, plaintextSigningSecret } = (await createRes.json()) as {
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
      };
      assert.equal(endpoint.hasProviderApiKey, false);
      assert.equal(endpoint.providerApiKeyMasked, null);

      // Attach encrypted provider read-only key via PATCH
      const patchRes = await app.request(`http://localhost/api/endpoints/${endpoint.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          providerApiKey: "rk_live_secret_9876",
        }),
      });
      assert.equal(patchRes.status, 200);
      const patchJson = (await patchRes.json()) as { endpoint: EndpointPublicView };
      assert.equal(patchJson.endpoint.hasProviderApiKey, true);
      assert.equal(patchJson.endpoint.providerApiKeyMasked, "••••9876");

      const stored = getEndpointById(db, endpoint.id)!;
      assert.ok(stored.providerApiKeyEnc?.startsWith("v1:1:"));
      assert.equal(getEndpointProviderApiKey(stored), "rk_live_secret_9876");

      // Updating unrelated field preserves providerApiKey
      const renameRes = await app.request(`http://localhost/api/endpoints/${endpoint.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ name: "Stripe Sync Endpoint Renamed" }),
      });
      assert.equal(renameRes.status, 200);
      const renamedJson = (await renameRes.json()) as { endpoint: EndpointPublicView };
      assert.equal(renamedJson.endpoint.hasProviderApiKey, true);
      assert.equal(renamedJson.endpoint.providerApiKeyMasked, "••••9876");

      // Ingest a newer cancellation webhook for cus_ledger_02
      const newerCancelPayload = buildProviderPayload("stripe", {
        providerEventId: "evt_newer_cancel",
        eventType: "customer.subscription.deleted",
        customerId: "cus_ledger_02",
        customerEmail: "ledger@saas.io",
        planId: "pro_monthly",
        billingStatus: "canceled",
        createdAt: 1_760_000_000,
      });
      const rawBody = JSON.stringify(newerCancelPayload);
      const signed = signPayload("stripe", rawBody, plaintextSigningSecret);
      const ingestRes = await app.request(`http://localhost/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [signed.headerName]: signed.headerValue,
        },
        body: rawBody,
      });
      assert.equal(ingestRes.status, 202);

      // Run POST /api/endpoints/:id/provider-sync -> hybrid merge!
      const syncRes = await app.request(
        `http://localhost/api/endpoints/${endpoint.id}/provider-sync`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: cookie },
          body: JSON.stringify({}),
        },
      );
      assert.equal(syncRes.status, 200);
      const syncJson = (await syncRes.json()) as {
        audit: DriftAuditRecord;
        syncedProviderCount: number;
        sourceMode: string;
      };

      assert.equal(syncJson.sourceMode, "hybrid");
      assert.equal(syncJson.syncedProviderCount, 2);
      assert.equal(syncJson.audit.sourceMode, "hybrid");
      assert.equal(syncJson.audit.totalChecked, 3);
      assert.equal(syncJson.audit.churnRiskCount, 1); // cus_preinstall_01
      assert.equal(syncJson.audit.revenueLeakCount, 2); // cus_ledger_02 + cus_orphan_03

      const byCus = new Map(syncJson.audit.items.map((item) => [item.customerId, item]));
      assert.equal(byCus.get("cus_preinstall_01")?.driftKind, "paid_missing_access");
      assert.equal(byCus.get("cus_preinstall_01")?.latestEventId, null);
      assert.equal(byCus.get("cus_ledger_02")?.driftKind, "canceled_retains_access");
      assert.ok(byCus.get("cus_ledger_02")?.latestEventId);
      assert.equal(byCus.get("cus_orphan_03")?.driftKind, "canceled_retains_access");
      assert.equal(byCus.get("cus_orphan_03")?.providerStatus, "missing");

      // Generic endpoint rejects provider-sync without providerSnapshot, succeeds when inline providerSnapshot provided
      const genRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          name: "Generic Endpoint",
          provider: "generic",
          targetUrl: "https://app.example.com/webhooks/generic",
          providerApiKey: "gen_key_1234",
        }),
      });
      const { endpoint: genEp } = (await genRes.json()) as { endpoint: EndpointPublicView };

      const unsupportedRes = await app.request(
        `http://localhost/api/endpoints/${genEp.id}/provider-sync`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: cookie },
          body: JSON.stringify({ appSnapshot: [] }),
        },
      );
      assert.equal(unsupportedRes.status, 400);

      const inlineProviderSyncRes = await app.request(
        `http://localhost/api/endpoints/${genEp.id}/provider-sync`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: cookie },
          body: JSON.stringify({
            providerSnapshot: [
              {
                customerId: "cus_gen_pre",
                customerEmail: "gen@acme.io",
                planId: "scale",
                billingStatus: "active",
              },
            ],
            appSnapshot: [],
          }),
        },
      );
      assert.equal(inlineProviderSyncRes.status, 200);
      const inlineJson = (await inlineProviderSyncRes.json()) as { audit: DriftAuditRecord };
      assert.equal(inlineJson.audit.churnRiskCount, 1);

      // Clearing providerApiKey via PATCH removes encrypted key and masked display
      const clearKeyRes = await app.request(`http://localhost/api/endpoints/${genEp.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ providerApiKey: null }),
      });
      assert.equal(clearKeyRes.status, 200);
      const clearedJson = (await clearKeyRes.json()) as { endpoint: EndpointPublicView };
      assert.equal(clearedJson.endpoint.hasProviderApiKey, false);
      assert.equal(clearedJson.endpoint.providerApiKeyMasked, null);
    } finally {
      db.close();
    }
  });
});
