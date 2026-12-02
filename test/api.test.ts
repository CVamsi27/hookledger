import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { startServer } from "../src/server/index.ts";
import { buildProviderPayload, signPayload } from "../src/server/providers.ts";
import type {
  DeliveryAttemptRecord,
  DeliveryJobRecord,
  DriftAuditRecord,
  EndpointPublicView,
  WebhookEventRecord,
} from "../src/shared/types.ts";

async function loginCookieOverHttp(baseUrl: string, email: string): Promise<string> {
  const reqRes = await fetch(`${baseUrl}/api/auth/request-link`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  assert.equal(reqRes.status, 200);
  const { devToken } = (await reqRes.json()) as { devToken: string };
  assert.ok(devToken);

  const verifyRes = await fetch(`${baseUrl}/api/auth/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: devToken }),
  });
  assert.equal(verifyRes.status, 200);
  const setCookie = verifyRes.headers.get("set-cookie");
  assert.ok(setCookie);
  return setCookie.split(";")[0];
}

describe("API end-to-end: ingest, idempotency, replay, demo seed & heal", () => {
  let tmpDir: string;
  let serverInstance: Awaited<ReturnType<typeof startServer>>;
  let downstreamServer: ReturnType<typeof createServer>;
  let downstreamUrl: string;
  let sessionCookie: string;
  const receivedByDownstream: Array<{
    headers: Record<string, string | string[] | undefined>;
    body: string;
  }> = [];

  before(async () => {
    tmpDir = mkdtempSync(path.join(os.tmpdir(), "hookledger-api-test-"));
    const dbPath = path.join(tmpDir, "test.db");

    downstreamServer = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        receivedByDownstream.push({
          headers: req.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        });
        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => {
      downstreamServer.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = downstreamServer.address() as AddressInfo;
    downstreamUrl = `http://127.0.0.1:${addr.port}/webhooks/stripe`;

    serverInstance = await startServer({
      port: 0,
      hostname: "127.0.0.1",
      dbPath,
    });

    sessionCookie = await loginCookieOverHttp(serverInstance.baseUrl, "api-owner@acme.io");
  });

  after(async () => {
    await serverInstance.close();
    await new Promise<void>((resolve, reject) => {
      downstreamServer.close((err) => (err ? reject(err) : resolve()));
    });
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("creates endpoint with masked secret, enqueues signed ingest (202), enforces duplicate idempotency, rejects bad sig, and replays", async () => {
    // Unauthenticated request is rejected with 401
    const unauthRes = await fetch(`${serverInstance.baseUrl}/api/endpoints`);
    assert.equal(unauthRes.status, 401);

    const createRes = await fetch(`${serverInstance.baseUrl}/api/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: sessionCookie,
      },
      body: JSON.stringify({
        name: "Test Stripe Endpoint",
        provider: "stripe",
        targetUrl: downstreamUrl,
      }),
    });
    assert.equal(createRes.status, 201);
    const { endpoint, plaintextSigningSecret } = (await createRes.json()) as {
      endpoint: EndpointPublicView;
      plaintextSigningSecret: string;
    };
    assert.ok(endpoint.ingestKey.startsWith("ing_"));
    assert.ok(plaintextSigningSecret.startsWith("whsec_"));
    assert.match(endpoint.signingSecretMasked, /^whsec_••••/);
    assert.equal((endpoint as unknown as Record<string, unknown>).signingSecret, undefined);

    // PATCH endpoint name
    const patchRes = await fetch(`${serverInstance.baseUrl}/api/endpoints/${endpoint.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Cookie: sessionCookie,
      },
      body: JSON.stringify({ name: "Test Stripe Endpoint v2" }),
    });
    assert.equal(patchRes.status, 200);
    const patched = (await patchRes.json()) as { endpoint: EndpointPublicView };
    assert.equal(patched.endpoint.name, "Test Stripe Endpoint v2");

    const payload = buildProviderPayload("stripe", {
      providerEventId: "evt_api_test_01",
      customerId: "cus_api_01",
      customerEmail: "api@example.com",
      planId: "pro_monthly",
      amountCents: 4900,
    });
    const rawBody = JSON.stringify(payload);
    const signed = signPayload("stripe", rawBody, plaintextSigningSecret);

    // 1. Valid signed ingest returns 202 Accepted and enqueues delivery job (public /ingest route)
    const ingestRes = await fetch(`${serverInstance.baseUrl}/ingest/${endpoint.ingestKey}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [signed.headerName]: signed.headerValue,
      },
      body: rawBody,
    });
    assert.equal(ingestRes.status, 202);
    const ingestJson = (await ingestRes.json()) as {
      ok: boolean;
      duplicate: boolean;
      queued: boolean;
      event: WebhookEventRecord;
      job: DeliveryJobRecord;
    };
    assert.equal(ingestJson.ok, true);
    assert.equal(ingestJson.duplicate, false);
    assert.equal(ingestJson.queued, true);
    assert.equal(ingestJson.job.eventId, ingestJson.event.id);
    assert.ok(ingestJson.event.providerCreatedAt);

    // Drain async queue deterministically and inspect event + deliveryJob + attempts
    await serverInstance.worker.drainDueJobs();

    const detailRes = await fetch(`${serverInstance.baseUrl}/api/events/${ingestJson.event.id}`, {
      headers: { Cookie: sessionCookie },
    });
    assert.equal(detailRes.status, 200);
    const detailJson = (await detailRes.json()) as {
      event: WebhookEventRecord;
      attempts: DeliveryAttemptRecord[];
      deliveryJob: DeliveryJobRecord | null;
    };
    assert.equal(detailJson.event.deliveryStatus, "delivered");
    assert.equal(detailJson.attempts.length, 1);
    assert.equal(detailJson.attempts[0].httpStatus, 200);
    assert.equal(detailJson.deliveryJob?.status, "succeeded");
    assert.equal(receivedByDownstream.length, 1);
    assert.equal(receivedByDownstream[0].body, rawBody);
    assert.equal(
      receivedByDownstream[0].headers["x-hookledger-event-id"],
      ingestJson.event.id,
    );
    assert.equal(receivedByDownstream[0].headers["x-hookledger-attempt"], "1");

    // 2. Duplicate delivery (same providerEventId) is recorded as 200 and NOT forwarded again
    const dupRes = await fetch(`${serverInstance.baseUrl}/ingest/${endpoint.ingestKey}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [signed.headerName]: signed.headerValue,
      },
      body: rawBody,
    });
    assert.equal(dupRes.status, 200);
    const dupJson = (await dupRes.json()) as {
      duplicate: boolean;
      duplicateOfEventId: string;
      event: WebhookEventRecord;
    };
    assert.equal(dupJson.duplicate, true);
    assert.equal(dupJson.duplicateOfEventId, ingestJson.event.id);
    assert.equal(dupJson.event.isDuplicate, true);
    assert.equal(dupJson.event.deliveryStatus, "duplicate");
    assert.equal(receivedByDownstream.length, 1);

    // 3. Invalid signature probe is rejected (401) and NOT forwarded
    const badRes = await fetch(`${serverInstance.baseUrl}/ingest/${endpoint.ingestKey}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Stripe-Signature": `t=${Math.floor(Date.now() / 1000)},v1=${"f".repeat(64)}`,
      },
      body: rawBody,
    });
    assert.equal(badRes.status, 401);
    const badJson = (await badRes.json()) as {
      rejected: boolean;
      event: WebhookEventRecord;
    };
    assert.equal(badJson.rejected, true);
    assert.equal(badJson.event.signatureValid, false);
    assert.equal(badJson.event.deliveryStatus, "rejected_signature");
    assert.equal(receivedByDownstream.length, 1);

    // 4. Manual replay forwards raw bytes with attempt #2
    const replayRes = await fetch(
      `${serverInstance.baseUrl}/api/events/${ingestJson.event.id}/replay`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: sessionCookie,
        },
        body: JSON.stringify({ targetUrl: downstreamUrl, triggerSource: "localhost_replay" }),
      },
    );
    assert.equal(replayRes.status, 200);
    const replayJson = (await replayRes.json()) as {
      ok: boolean;
      attempt: DeliveryAttemptRecord;
    };
    assert.equal(replayJson.ok, true);
    assert.equal(receivedByDownstream.length, 2);
    assert.equal(receivedByDownstream[1].headers["x-hookledger-attempt"], "2");
  });

  it("seeds demo billing incident with 2 drifted items and heals drift to 0 after replay", async () => {
    const seedRes = await fetch(`${serverInstance.baseUrl}/api/demo/seed`, {
      method: "POST",
      headers: { Cookie: sessionCookie },
    });
    assert.equal(seedRes.status, 201);
    const seedData = (await seedRes.json()) as {
      endpoint: EndpointPublicView;
      events: WebhookEventRecord[];
      driftAudit: DriftAuditRecord;
    };

    assert.equal(seedData.endpoint.name, "Acme SaaS — Stripe Billing");
    assert.equal((seedData.endpoint as unknown as Record<string, unknown>).signingSecret, undefined);
    assert.equal(seedData.events.length, 7);
    assert.equal(seedData.driftAudit.sourceMode, "webhook_ledger");
    assert.equal(seedData.driftAudit.totalChecked, 5);
    assert.equal(seedData.driftAudit.syncedCount, 3);
    assert.equal(seedData.driftAudit.churnRiskCount, 1);
    assert.equal(seedData.driftAudit.revenueLeakCount, 1);

    const drifted = seedData.driftAudit.items.filter((item) => item.driftKind !== "synced");
    assert.equal(drifted.length, 2);

    const churnItem = drifted.find((item) => item.driftKind === "paid_missing_access");
    const leakItem = drifted.find((item) => item.driftKind === "canceled_retains_access");
    assert.ok(churnItem?.latestEventId);
    assert.ok(leakItem?.latestEventId);

    // Replay & Heal both drifted items
    for (const item of [churnItem, leakItem]) {
      const healRes = await fetch(
        `${serverInstance.baseUrl}/api/events/${item.latestEventId}/replay`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: sessionCookie,
          },
          body: JSON.stringify({ triggerSource: "heal" }),
        },
      );
      assert.equal(healRes.status, 200);
      const healJson = (await healRes.json()) as {
        ok: boolean;
        event: WebhookEventRecord;
        attempt: DeliveryAttemptRecord;
      };
      assert.equal(healJson.ok, true);
      assert.equal(healJson.attempt.httpStatus, 200);
      assert.equal(healJson.event.deliveryStatus, "delivered");
    }

    // Re-run drift audit -> 0 drift!
    const reAuditRes = await fetch(
      `${serverInstance.baseUrl}/api/endpoints/${seedData.endpoint.id}/drift-audit`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: sessionCookie,
        },
        body: JSON.stringify({}),
      },
    );
    assert.equal(reAuditRes.status, 200);
    const { audit } = (await reAuditRes.json()) as { audit: DriftAuditRecord };
    assert.equal(audit.totalChecked, 5);
    assert.equal(audit.syncedCount, 5);
    assert.equal(audit.churnRiskCount, 0);
    assert.equal(audit.revenueLeakCount, 0);
    assert.equal(audit.planMismatchCount, 0);
  });
});
