import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import {
  formatDiscordAlertPayload,
  formatSlackAlertPayload,
  verifyAlertWebhookSignature,
} from "../src/server/alerts.ts";
import { createApp } from "../src/server/app.ts";
import { createDatabase, enqueueDeliveryJob } from "../src/server/db.ts";
import { buildProviderPayload, signPayload } from "../src/server/providers.ts";
import { runRetentionPurge } from "../src/server/retention.ts";
import { createDriftScheduler } from "../src/server/scheduler.ts";
import { createDeliveryWorker } from "../src/server/worker.ts";
import type {
  AlertChannelPublicView,
  AlertDeliveryRecord,
  BulkReplayResult,
  DriftScheduleRecord,
  EndpointPublicView,
  RetentionPurgeResult,
  WebhookEventRecord,
} from "../src/shared/types.ts";

function insertWebhookEvent(
  db: DatabaseSync,
  input: {
    endpointId: string;
    provider: string;
    providerEventId: string;
    providerCreatedAt?: string | null;
    eventType: string;
    signatureValid: boolean;
    isDuplicate: boolean;
    customerEmail: string | null;
    customerId: string | null;
    subscriptionId: string | null;
    planId: string | null;
    billingStatus: string | null;
    amountCents: number | null;
    currency: string | null;
    headers: Record<string, string>;
    rawBody: string;
    deliveryStatus: string;
    createdAt?: string;
  },
): { id: string } {
  const id = `evt_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
  const createdAt = input.createdAt ?? new Date().toISOString();
  db.prepare(
    `INSERT INTO webhook_events (
      id, endpoint_id, provider, provider_event_id, provider_created_at,
      event_type, signature_valid, is_duplicate, customer_email, customer_id,
      subscription_id, plan_id, billing_status, amount_cents, currency,
      headers_json, raw_body, delivery_status, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.endpointId,
    input.provider,
    input.providerEventId,
    input.providerCreatedAt ?? null,
    input.eventType,
    input.signatureValid ? 1 : 0,
    input.isDuplicate ? 1 : 0,
    input.customerEmail,
    input.customerId,
    input.subscriptionId,
    input.planId,
    input.billingStatus,
    input.amountCents,
    input.currency,
    JSON.stringify(input.headers),
    input.rawBody,
    input.deliveryStatus,
    createdAt,
  );
  return { id };
}

async function authenticateWorkspace(
  app: ReturnType<typeof createApp>,
  email: string,
): Promise<{ cookie: string; workspaceId: string }> {
  const reqRes = await app.request("http://localhost/api/auth/request-link", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  assert.equal(reqRes.status, 200);
  const { devToken } = (await reqRes.json()) as { devToken: string };

  const verifyRes = await app.request("http://localhost/api/auth/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: devToken }),
  });
  assert.equal(verifyRes.status, 200);
  const verifyJson = (await verifyRes.json()) as { workspace: { id: string } };
  const cookie = (verifyRes.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
  return { cookie, workspaceId: verifyJson.workspace.id };
}

describe("v1.0 Alerts, Drift Scheduler, Bulk Replay & Retention Purge", () => {
  it("ships valid Phase 3 PostgreSQL migration DDL with FORCE ROW LEVEL SECURITY", () => {
    const sql = readFileSync(
      path.resolve(import.meta.dirname, "../migrations/003_phase3_tunnels_alerts_bulk.sql"),
      "utf8",
    );
    assert.match(sql, /ADD COLUMN IF NOT EXISTS delivery_channel/i);
    for (const table of [
      "tunnel_sessions",
      "alert_channels",
      "alert_deliveries",
      "drift_schedules",
    ]) {
      assert.match(sql, new RegExp(`CREATE TABLE IF NOT EXISTS ${table}`, "i"));
      assert.match(sql, new RegExp(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`, "i"));
      assert.match(sql, new RegExp(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`, "i"));
    }
    assert.match(sql, /app\.current_workspace_id/i);
  });

  it("formats Slack and Discord payloads, signs webhooks, retries 5xx alerts, blocks SSRF alerts, and fires on DLQ", async () => {
    const slack = formatSlackAlertPayload({
      eventKind: "drift_detected",
      workspaceId: "ws_1",
      endpointName: "Stripe Prod",
      provider: "stripe",
      severity: "critical",
      title: "2 Drifts Detected",
      summary: "1 churn risk, 1 revenue leak",
      details: { Audit: "aud_1" },
    });
    assert.ok(Array.isArray(slack.blocks));

    const discord = formatDiscordAlertPayload({
      eventKind: "dead_letter",
      workspaceId: "ws_1",
      severity: "warning",
      title: "DLQ Alert",
      summary: "Moved to DLQ",
    });
    const embeds = discord.embeds as Array<{ color: number }>;
    assert.equal(embeds[0]!.color, 0xf59e0b);

    const db = createDatabase(":memory:");
    const capturedRequests: Array<{ url: string; headers: Headers; body: string }> = [];
    let attemptCounter = 0;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = new Headers(init?.headers);
      const body = String(init?.body ?? "");
      capturedRequests.push({ url, headers, body });

      // Simulate transient 503 on first alert attempt, then 200 OK
      if (url.startsWith("https://hooks.slack.test/")) {
        attemptCounter += 1;
        if (attemptCounter === 1) {
          return new Response("transient error", { status: 503 });
        }
        return new Response("ok", { status: 200 });
      }
      if (url.startsWith("https://alerts.partner.test/")) {
        return new Response("ok", { status: 200 });
      }
      // Downstream event delivery always fails 500 to force DLQ
      return new Response("downstream down", { status: 500 });
    };

    try {
      const app = createApp({
        db,
        fetcher: mockFetch,
        egressMode: "strict",
        dnsLookup: async () => ["93.184.216.34"],
        alertRetryBackoffMs: [10],
      });

      const ownerA = await authenticateWorkspace(app, "alerts-a@hookledger.test");
      const ownerB = await authenticateWorkspace(app, "alerts-b@hookledger.test");

      // Private SSRF webhook target rejected in strict mode
      const ssrfChannel = await app.request("http://localhost/api/alert-channels", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerA.cookie },
        body: JSON.stringify({
          kind: "webhook",
          label: "SSRF Probe",
          target: "http://169.254.169.254/latest/meta-data/",
        }),
      });
      assert.equal(ssrfChannel.status, 403);

      // Create Slack channel + HMAC Webhook channel
      const slackCreate = await app.request("http://localhost/api/alert-channels", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerA.cookie },
        body: JSON.stringify({
          kind: "slack",
          label: "Ops Slack",
          target: "https://hooks.slack.test/services/T00/B00/SECRET9999",
          notifyOnDrift: true,
          notifyOnDlq: true,
        }),
      });
      assert.equal(slackCreate.status, 201);
      const { channel: slackCh } = (await slackCreate.json()) as {
        channel: AlertChannelPublicView;
      };
      assert.equal(slackCh.targetMasked.includes("SECRET9999"), false);
      assert.ok(slackCh.targetMasked.endsWith("9999"));

      const webhookCreate = await app.request("http://localhost/api/alert-channels", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerA.cookie },
        body: JSON.stringify({
          kind: "webhook",
          label: "Signed Webhook",
          target: "https://alerts.partner.test/hookledger-events",
          signingSecret: "whsec_alert_hmac_secret",
          notifyOnDrift: false,
          notifyOnDlq: true,
        }),
      });
      assert.equal(webhookCreate.status, 201);

      // Cross-tenant GET / TEST / DELETE blocked with 404
      const crossTest = await app.request(
        `http://localhost/api/alert-channels/${slackCh.id}/test`,
        {
          method: "POST",
          headers: { Cookie: ownerB.cookie },
        },
      );
      assert.equal(crossTest.status, 404);

      // Test channel triggers 503 -> retry -> 200 OK
      const testRes = await app.request(
        `http://localhost/api/alert-channels/${slackCh.id}/test`,
        {
          method: "POST",
          headers: { Cookie: ownerA.cookie },
        },
      );
      assert.equal(testRes.status, 200);
      const { delivery } = (await testRes.json()) as { delivery: AlertDeliveryRecord };
      assert.equal(delivery.status, "sent");
      assert.equal(delivery.httpStatus, 200);
      assert.equal(attemptCounter, 2);

      // Create endpoint + ingest event, then exhaust maxAttempts=1 worker to fire DLQ alert
      const epRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerA.cookie },
        body: JSON.stringify({
          name: "DLQ Test Endpoint",
          provider: "stripe",
          targetUrl: "https://app.customer.test/webhooks/stripe",
          signingSecret: "whsec_dlq_1",
        }),
      });
      assert.equal(epRes.status, 201);
      const { endpoint } = (await epRes.json()) as { endpoint: EndpointPublicView };

      const rawBody = JSON.stringify(
        buildProviderPayload("stripe", {
          providerEventId: "evt_dlq_trigger_1",
          eventType: "invoice.payment_failed",
          customerId: "cus_dlq_1",
          planId: "pro",
          billingStatus: "past_due",
        }),
      );
      const sig = signPayload("stripe", rawBody, "whsec_dlq_1");
      const ingestRes = await app.request(`http://localhost/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", [sig.headerName]: sig.headerValue },
        body: rawBody,
      });
      assert.equal(ingestRes.status, 202);

      // Run standalone worker with maxAttempts=1 wired to DLQ alert callback via startServer pattern / worker.ts
      const worker = createDeliveryWorker({
        db,
        fetcher: mockFetch,
        egressMode: "strict",
        dnsLookup: async () => ["93.184.216.34"],
        maxAttempts: 1,
        backoffScheduleMs: [0],
        disableJitter: true,
        onDeadLetter: async (info) => {
          const { dispatchWorkspaceAlerts } = await import("../src/server/alerts.ts");
          await dispatchWorkspaceAlerts(
            db,
            {
              eventKind: "dead_letter",
              workspaceId: info.workspaceId,
              endpointId: info.endpointId,
              endpointName: endpoint.name,
              provider: endpoint.provider,
              severity: "critical",
              title: "Dead Letter Event",
              summary: `Event ${info.eventId} hit DLQ`,
            },
            {
              fetcher: mockFetch,
              egressMode: "strict",
              dnsLookup: async () => ["93.184.216.34"],
              retryBackoffMs: [10],
            },
          );
        },
      });
      await worker.drainDueJobs();

      const partnerReq = capturedRequests.find((r) =>
        r.url.startsWith("https://alerts.partner.test/"),
      );
      assert.ok(partnerReq, "Signed webhook channel should receive DLQ alert");
      assert.equal(
        verifyAlertWebhookSignature(
          partnerReq.body,
          partnerReq.headers.get("x-hookledger-signature"),
          "whsec_alert_hmac_secret",
        ),
        true,
      );

      const deliveriesRes = await app.request("http://localhost/api/alert-deliveries", {
        headers: { Cookie: ownerA.cookie },
      });
      assert.equal(deliveriesRes.status, 200);
      const deliveriesData = (await deliveriesRes.json()) as {
        deliveries: AlertDeliveryRecord[];
      };
      assert.ok(deliveriesData.deliveries.some((d) => d.eventKind === "dead_letter" && d.status === "sent"));
    } finally {
      db.close();
    }
  });

  it("runs due drift schedules, dispatches drift_detected alert, performs bulk replay, and purges expired retention data", async () => {
    const db = createDatabase(":memory:");
    const alertPayloads: Array<{ url: string; body: string }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "https://app.customer.test/api/entitlements-snapshot") {
        return new Response(
          JSON.stringify({
            entitlements: [
              {
                customerId: "cus_sched_churn",
                customerEmail: "churn@acme.test",
                planId: "free",
                status: "free",
              },
              {
                customerId: "cus_ok_2",
                customerEmail: "ok@acme.test",
                planId: "pro",
                status: "active",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.startsWith("https://hooks.slack.test/")) {
        alertPayloads.push({ url, body: String(init?.body ?? "") });
        return new Response("ok", { status: 200 });
      }
      return new Response("server error", { status: 500 });
    };

    try {
      const scheduler = createDriftScheduler({
        db,
        fetcher: mockFetch,
        egressMode: "strict",
        dnsLookup: async () => ["93.184.216.34"],
        retryBackoffMs: [5],
      });

      const app = createApp({
        db,
        fetcher: mockFetch,
        egressMode: "strict",
        dnsLookup: async () => ["93.184.216.34"],
        scheduler,
        alertRetryBackoffMs: [5],
      });

      const ownerA = await authenticateWorkspace(app, "ops-a@hookledger.test");
      const ownerB = await authenticateWorkspace(app, "ops-b@hookledger.test");

      // Create Drift alert channel
      const achRes = await app.request("http://localhost/api/alert-channels", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerA.cookie },
        body: JSON.stringify({
          kind: "slack",
          label: "Drift Slack",
          target: "https://hooks.slack.test/services/T1/B1/DRIFT1",
          notifyOnDrift: true,
          notifyOnDlq: false,
        }),
      });
      assert.equal(achRes.status, 201);

      const epRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerA.cookie },
        body: JSON.stringify({
          name: "Scheduler & Bulk Endpoint",
          provider: "stripe",
          targetUrl: "https://app.customer.test/webhooks/stripe",
          snapshotUrl: "https://app.customer.test/api/entitlements-snapshot",
          signingSecret: "whsec_sched_bulk_1",
        }),
      });
      assert.equal(epRes.status, 201);
      const { endpoint } = (await epRes.json()) as { endpoint: EndpointPublicView };

      // Insert 1 active paid event (for drift + bulk replay test), 1 failed event, 1 dead_letter event, 1 delivered event, 1 bad sig event
      const activeRaw = JSON.stringify(
        buildProviderPayload("stripe", {
          providerEventId: "evt_sched_paid_1",
          eventType: "invoice.paid",
          customerId: "cus_sched_churn",
          customerEmail: "churn@acme.test",
          planId: "pro",
          billingStatus: "active",
        }),
      );
      const failedEv = insertWebhookEvent(db, {
        endpointId: endpoint.id,
        provider: "stripe",
        providerEventId: "evt_bulk_failed_1",
        providerCreatedAt: "2026-12-01T10:00:00.000Z",
        eventType: "invoice.paid",
        signatureValid: true,
        isDuplicate: false,
        customerEmail: "churn@acme.test",
        customerId: "cus_sched_churn",
        subscriptionId: "sub_1",
        planId: "pro",
        billingStatus: "active",
        amountCents: 4900,
        currency: "usd",
        headers: { "content-type": "application/json" },
        rawBody: activeRaw,
        deliveryStatus: "failed",
        createdAt: new Date(Date.now() - 2 * 86_400_000).toISOString(),
      });
      const dlqEv = insertWebhookEvent(db, {
        endpointId: endpoint.id,
        provider: "stripe",
        providerEventId: "evt_bulk_dlq_1",
        providerCreatedAt: "2026-12-01T11:00:00.000Z",
        eventType: "customer.subscription.updated",
        signatureValid: true,
        isDuplicate: false,
        customerEmail: "ok@acme.test",
        customerId: "cus_ok_2",
        subscriptionId: "sub_2",
        planId: "pro",
        billingStatus: "active",
        amountCents: 4900,
        currency: "usd",
        headers: { "content-type": "application/json" },
        rawBody: activeRaw,
        deliveryStatus: "dead_letter",
      });
      const deliveredEv = insertWebhookEvent(db, {
        endpointId: endpoint.id,
        provider: "stripe",
        providerEventId: "evt_bulk_delivered_1",
        providerCreatedAt: "2026-12-01T09:00:00.000Z",
        eventType: "invoice.paid",
        signatureValid: true,
        isDuplicate: false,
        customerEmail: "ok@acme.test",
        customerId: "cus_ok_2",
        subscriptionId: "sub_2",
        planId: "pro",
        billingStatus: "active",
        amountCents: 4900,
        currency: "usd",
        headers: { "content-type": "application/json" },
        rawBody: activeRaw,
        deliveryStatus: "delivered",
      });
      const badSigEv = insertWebhookEvent(db, {
        endpointId: endpoint.id,
        provider: "stripe",
        providerEventId: "evt_bad_sig_never_replay",
        eventType: "invoice.paid",
        signatureValid: false,
        isDuplicate: false,
        customerEmail: null,
        customerId: null,
        subscriptionId: null,
        planId: null,
        billingStatus: null,
        amountCents: null,
        currency: null,
        headers: {},
        rawBody: "{}",
        deliveryStatus: "rejected_signature",
      });
      assert.ok(badSigEv.id);

      // Schedule due immediately in the past and run via scheduler.runDueSchedules
      const pastIso = new Date(Date.now() - 60_000).toISOString();
      const putSchedRes = await app.request(
        `http://localhost/api/endpoints/${endpoint.id}/drift-schedule`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json", Cookie: ownerA.cookie },
          body: JSON.stringify({
            enabled: true,
            intervalMinutes: 60,
            sourceMode: "webhook_ledger",
            nextRunAt: pastIso,
          }),
        },
      );
      assert.equal(putSchedRes.status, 200);
      const { schedule } = (await putSchedRes.json()) as { schedule: DriftScheduleRecord };
      assert.equal(schedule.intervalMinutes, 60);

      const schedResults = await scheduler.runDueSchedules();
      assert.equal(schedResults.length, 1);
      assert.equal(schedResults[0]!.audit?.churnRiskCount, 1);
      assert.equal(schedResults[0]!.alertsSent, 1);
      assert.ok(alertPayloads.some((p) => p.body.includes("Entitlement Drift Detected")));

      // Verify bulk replay rejects invalid statuses (e.g. rejected_signature) and foreign endpointId
      const badBulkRes = await app.request("http://localhost/api/events/bulk-replay", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerA.cookie },
        body: JSON.stringify({ statuses: ["rejected_signature"] }),
      });
      assert.equal(badBulkRes.status, 400);

      const crossBulkRes = await app.request("http://localhost/api/events/bulk-replay", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerB.cookie },
        body: JSON.stringify({ endpointId: endpoint.id }),
      });
      assert.equal(crossBulkRes.status, 404);

      // Also enqueue one existing active job on dlqEv to confirm skippedCount increments cleanly
      enqueueDeliveryJob(db, { eventId: dlqEv.id, endpointId: endpoint.id });

      const bulkRes = await app.request("http://localhost/api/events/bulk-replay", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerA.cookie },
        body: JSON.stringify({
          endpointId: endpoint.id,
          statuses: ["failed", "dead_letter"],
          staggerMs: 50,
        }),
      });
      assert.equal(bulkRes.status, 202);
      const bulkData = (await bulkRes.json()) as BulkReplayResult;
      assert.equal(bulkData.matchedCount, 2);
      assert.equal(bulkData.enqueuedCount, 1);
      assert.equal(bulkData.skippedCount, 1);
      assert.deepEqual(bulkData.eventIds, [failedEv.id]);

      // Verify delivered event stayed untouched
      const evAfterBulk = db
        .prepare("SELECT delivery_status FROM webhook_events WHERE id = ?")
        .get(deliveredEv.id) as { delivery_status: string };
      assert.equal(evAfterBulk.delivery_status, "delivered");

      // Insert an old expired event (> 45 days old) and verify retention purge cleans only expired rows
      const oldCreatedAt = new Date(Date.now() - 45 * 86_400_000).toISOString();
      const oldEv = insertWebhookEvent(db, {
        endpointId: endpoint.id,
        provider: "stripe",
        providerEventId: "evt_old_expired_1",
        eventType: "invoice.paid",
        signatureValid: true,
        isDuplicate: false,
        customerEmail: "old@acme.test",
        customerId: "cus_old_1",
        subscriptionId: null,
        planId: "pro",
        billingStatus: "active",
        amountCents: 1900,
        currency: "usd",
        headers: {},
        rawBody: "{}",
        deliveryStatus: "delivered",
        createdAt: oldCreatedAt,
      });
      assert.ok(oldEv.id);

      const purgeRes = await app.request("http://localhost/api/maintenance/purge", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerA.cookie },
        body: JSON.stringify({ retentionDays: 30 }),
      });
      assert.equal(purgeRes.status, 200);
      const { result: purgeResult } = (await purgeRes.json()) as {
        result: RetentionPurgeResult;
      };
      assert.equal(purgeResult.retentionDays, 30);
      assert.equal(purgeResult.deletedEvents, 1);

      // Confirm recent events, endpoint, and drift_audits are preserved
      const remainingOld = db
        .prepare("SELECT id FROM webhook_events WHERE id = ?")
        .get(oldEv.id);
      assert.equal(remainingOld, undefined);

      const auditCount = db
        .prepare("SELECT COUNT(*) AS cnt FROM drift_audits WHERE endpoint_id = ?")
        .get(endpoint.id) as { cnt: number };
      assert.equal(auditCount.cnt, 1);

      const directPurge = runRetentionPurge(db, { retentionDays: 30 });
      assert.equal(directPurge.deletedEvents, 0);
    } finally {
      db.close();
    }
  });
});
