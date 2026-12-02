import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createDatabase } from "../src/server/db.ts";
import {
  computeEntitlementDrift,
  deriveProviderEntitlements,
  runDriftAudit,
} from "../src/server/reconciler.ts";
import type { AppEntitlementRecord, ProviderEntitlement } from "../src/shared/types.ts";

describe("reconciler: computeEntitlementDrift", () => {
  it("classifies synced, paid_missing_access, canceled_retains_access, and plan_mismatch", () => {
    const providerRecords: ProviderEntitlement[] = [
      {
        customerId: "cus_synced_paid",
        customerEmail: "synced@example.com",
        planId: "pro_monthly",
        billingStatus: "active",
        latestEventId: "evt_1",
      },
      {
        customerId: "cus_synced_canceled",
        customerEmail: "churned@example.com",
        planId: "pro_monthly",
        billingStatus: "canceled",
        latestEventId: "evt_2",
      },
      {
        customerId: "cus_churn_missing",
        customerEmail: "missing@example.com",
        planId: "pro_monthly",
        billingStatus: "active",
        latestEventId: "evt_3",
      },
      {
        customerId: "cus_churn_free",
        customerEmail: "stuckfree@example.com",
        planId: "team_annual",
        billingStatus: "active",
        latestEventId: "evt_4",
      },
      {
        customerId: "cus_leak",
        customerEmail: "leak@example.com",
        planId: "pro_monthly",
        billingStatus: "canceled",
        latestEventId: "evt_5",
      },
      {
        customerId: "cus_mismatch",
        customerEmail: "mismatch@example.com",
        planId: "enterprise",
        billingStatus: "active",
        latestEventId: "evt_6",
      },
    ];

    const appRecords: AppEntitlementRecord[] = [
      {
        customerId: "cus_synced_paid",
        planId: "pro_monthly",
        status: "active",
      },
      {
        customerId: "cus_synced_canceled",
        planId: "free",
        status: "canceled",
      },
      // cus_churn_missing absent from app DB
      {
        customerId: "cus_churn_free",
        planId: "free",
        status: "free",
      },
      {
        customerId: "cus_leak",
        planId: "pro_monthly",
        status: "active",
      },
      {
        customerId: "cus_mismatch",
        planId: "starter",
        status: "active",
      },
    ];

    const result = computeEntitlementDrift(providerRecords, appRecords);

    assert.equal(result.totalChecked, 6);
    assert.equal(result.syncedCount, 2);
    assert.equal(result.churnRiskCount, 2);
    assert.equal(result.revenueLeakCount, 1);
    assert.equal(result.planMismatchCount, 1);

    const byCustomer = new Map(result.items.map((item) => [item.customerId, item.driftKind]));
    assert.equal(byCustomer.get("cus_synced_paid"), "synced");
    assert.equal(byCustomer.get("cus_synced_canceled"), "synced");
    assert.equal(byCustomer.get("cus_churn_missing"), "paid_missing_access");
    assert.equal(byCustomer.get("cus_churn_free"), "paid_missing_access");
    assert.equal(byCustomer.get("cus_leak"), "canceled_retains_access");
    assert.equal(byCustomer.get("cus_mismatch"), "plan_mismatch");
  });
});

describe("reconciler: deriveProviderEntitlements", () => {
  it("uses chronological verified non-duplicate events per customer", () => {
    const db = createDatabase(":memory:");
    try {
      db.prepare(
        `INSERT INTO endpoints (id, name, provider, ingest_key, signing_secret, target_url, created_at)
         VALUES ('ep_1', 'Test', 'stripe', 'ing_1', 'whsec_1', 'http://127.0.0.1:9/hook', '2026-01-01T00:00:00.000Z')`,
      ).run();

      const insertEvent = db.prepare(
        `INSERT INTO webhook_events (
          id, endpoint_id, provider, provider_event_id, event_type,
          signature_valid, is_duplicate, customer_email, customer_id,
          plan_id, billing_status, headers_json, raw_body, delivery_status, created_at
        ) VALUES (?, 'ep_1', 'stripe', ?, ?, ?, ?, ?, ?, ?, ?, '{}', '{}', ?, ?)`,
      );

      insertEvent.run(
        "evt_a",
        "p_1",
        "invoice.paid",
        1,
        0,
        "user@example.com",
        "cus_1",
        "pro_monthly",
        "active",
        "delivered",
        "2026-01-01T00:01:00.000Z",
      );
      // Rejected signature event should be ignored even if newer.
      insertEvent.run(
        "evt_bad",
        "p_bad",
        "customer.subscription.deleted",
        0,
        0,
        "user@example.com",
        "cus_1",
        "pro_monthly",
        "canceled",
        "rejected_signature",
        "2026-01-01T00:02:00.000Z",
      );
      // Duplicate event should be ignored.
      insertEvent.run(
        "evt_dup",
        "p_1",
        "invoice.paid",
        1,
        1,
        "user@example.com",
        "cus_1",
        "starter",
        "active",
        "duplicate",
        "2026-01-01T00:03:00.000Z",
      );
      // Newer verified upgrade without email preserves earlier email.
      insertEvent.run(
        "evt_b",
        "p_2",
        "customer.subscription.updated",
        1,
        0,
        null,
        "cus_1",
        "team_annual",
        "active",
        "delivered",
        "2026-01-01T00:04:00.000Z",
      );

      const entitlements = deriveProviderEntitlements(db, "ep_1");
      assert.equal(entitlements.length, 1);
      assert.deepEqual(entitlements[0], {
        customerId: "cus_1",
        customerEmail: "user@example.com",
        planId: "team_annual",
        billingStatus: "active",
        latestEventId: "evt_b",
      });
    } finally {
      db.close();
    }
  });

  it("enforces monotonic COALESCE(provider_created_at, created_at) ordering so late older webhook never overwrites newer state", () => {
    const db = createDatabase(":memory:");
    try {
      db.prepare(
        `INSERT INTO endpoints (id, name, provider, ingest_key, signing_secret, target_url, created_at)
         VALUES ('ep_ooo', 'Stripe Out-of-Order', 'stripe', 'ing_ooo', 'whsec_ooo', 'http://127.0.0.1:9/hook', '2026-01-01T00:00:00.000Z')`,
      ).run();

      const insertEvent = db.prepare(
        `INSERT INTO webhook_events (
          id, endpoint_id, provider, provider_event_id, provider_created_at, event_type,
          signature_valid, is_duplicate, customer_email, customer_id,
          plan_id, billing_status, headers_json, raw_body, delivery_status, created_at
        ) VALUES (?, 'ep_ooo', 'stripe', ?, ?, ?, 1, 0, ?, ?, ?, ?, '{}', '{}', 'delivered', ?)`,
      );

      // Newer cancellation (provider t=200) arrives FIRST at ingest time 10:00:10
      insertEvent.run(
        "evt_sub_deleted_t200",
        "evt_stripe_del_200",
        "2026-12-01T10:03:20.000Z", // t=200
        "customer.subscription.deleted",
        "race@acme.io",
        "cus_race_1",
        "pro_monthly",
        "canceled",
        "2026-12-01T10:00:10.000Z",
      );

      // Older invoice.paid (provider t=100) arrives LATE at ingest time 10:00:45
      insertEvent.run(
        "evt_invoice_paid_t100",
        "evt_stripe_paid_100",
        "2026-12-01T10:01:40.000Z", // t=100
        "invoice.paid",
        "race@acme.io",
        "cus_race_1",
        "pro_monthly",
        "active",
        "2026-12-01T10:00:45.000Z",
      );

      const entitlements = deriveProviderEntitlements(db, "ep_ooo");
      assert.equal(entitlements.length, 1);
      assert.deepEqual(entitlements[0], {
        customerId: "cus_race_1",
        customerEmail: "race@acme.io",
        planId: "pro_monthly",
        billingStatus: "canceled",
        latestEventId: "evt_sub_deleted_t200",
      });

      const audit = runDriftAudit(db, "ep_ooo", [
        {
          customerId: "cus_race_1",
          customerEmail: "race@acme.io",
          planId: "pro_monthly",
          status: "active",
        },
      ]);
      assert.equal(audit.sourceMode, "webhook_ledger");
      assert.equal(audit.revenueLeakCount, 1);
      assert.equal(audit.items[0].driftKind, "canceled_retains_access");
      assert.equal(audit.items[0].latestEventId, "evt_sub_deleted_t200");
    } finally {
      db.close();
    }
  });
});
