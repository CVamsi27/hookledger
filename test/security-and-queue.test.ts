import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { createApp } from "../src/server/app.ts";
import { createApiKeyRecord } from "../src/server/auth.ts";
import {
  decryptSecret,
  encryptSecret,
  maskSecret,
  resolveMasterKey,
} from "../src/server/crypto.ts";
import {
  createDatabase,
  getDeliveryJobById,
  getEndpointById,
  getEventById,
  LOCAL_OSS_WORKSPACE_ID,
} from "../src/server/db.ts";
import {
  EgressBlockedError,
  isBlockedIp,
  safeOutboundFetch,
  validateOutboundUrl,
} from "../src/server/egress.ts";
import { startServer } from "../src/server/index.ts";
import { buildProviderPayload, signPayload } from "../src/server/providers.ts";
import { createDeliveryWorker, retryAfterDelayMs } from "../src/server/worker.ts";
import type {
  DeliveryAttemptRecord,
  DeliveryJobRecord,
  EndpointPublicView,
  WebhookEventRecord,
} from "../src/shared/types.ts";

describe("Phase 1 Security & Async Queue Verification", () => {
  it("1. handles 10 concurrent identical signed POST /ingest calls with 1 canonical (202), 9 duplicates (200), and 1 delivery", async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "hl-concurrent-"));
    let deliveryCount = 0;
    const downstream = createServer((_req, res) => {
      deliveryCount += 1;
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: true }));
    });

    await new Promise<void>((resolve) => downstream.listen(0, "127.0.0.1", () => resolve()));
    const addr = downstream.address() as AddressInfo;
    const targetUrl = `http://127.0.0.1:${addr.port}/hook`;

    const serverInstance = await startServer({
      port: 0,
      hostname: "127.0.0.1",
      dbPath: path.join(tmpDir, "concurrent.db"),
      pollIntervalMs: 5000,
    });

    try {
      const { plaintextKey } = createApiKeyRecord(serverInstance.db, {
        workspaceId: LOCAL_OSS_WORKSPACE_ID,
        name: "concurrent-test",
        role: "owner",
      });

      const epRes = await fetch(`${serverInstance.baseUrl}/api/endpoints`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${plaintextKey}`,
        },
        body: JSON.stringify({
          name: "Concurrent Dedupe",
          provider: "stripe",
          targetUrl,
        }),
      });
      assert.equal(epRes.status, 201);
      const { endpoint, plaintextSigningSecret } = (await epRes.json()) as {
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
      };

      const rawBody = JSON.stringify(
        buildProviderPayload("stripe", {
          providerEventId: "evt_concurrent_dedupe_1",
          customerId: "cus_conc_1",
        }),
      );
      const signed = signPayload("stripe", rawBody, plaintextSigningSecret);

      const responses = await Promise.all(
        Array.from({ length: 10 }, () =>
          fetch(`${serverInstance.baseUrl}/ingest/${endpoint.ingestKey}`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              [signed.headerName]: signed.headerValue,
            },
            body: rawBody,
          }),
        ),
      );

      const results = await Promise.all(
        responses.map(async (res) => ({
          status: res.status,
          body: (await res.json()) as {
            ok: boolean;
            duplicate: boolean;
            duplicateOfEventId?: string;
            event: WebhookEventRecord;
            job?: DeliveryJobRecord;
          },
        })),
      );

      const accepted = results.filter((r) => r.status === 202);
      const duplicates = results.filter((r) => r.status === 200);

      assert.equal(accepted.length, 1);
      assert.equal(duplicates.length, 9);
      assert.equal(accepted[0].body.duplicate, false);
      assert.equal(accepted[0].body.event.isDuplicate, false);
      assert.ok(accepted[0].body.job);

      const canonicalId = accepted[0].body.event.id;
      for (const dup of duplicates) {
        assert.equal(dup.body.duplicate, true);
        assert.equal(dup.body.event.isDuplicate, true);
        assert.equal(dup.body.duplicateOfEventId, canonicalId);
      }

      const jobCountRow = serverInstance.db
        .prepare("SELECT COUNT(*) AS cnt FROM delivery_jobs WHERE endpoint_id = ?")
        .get(endpoint.id) as { cnt: number };
      assert.equal(jobCountRow.cnt, 1);

      await serverInstance.worker.drainDueJobs();
      assert.equal(deliveryCount, 1);
    } finally {
      await serverInstance.close();
      await new Promise<void>((resolve, reject) =>
        downstream.close((err) => (err ? reject(err) : resolve())),
      );
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("2. rejects > 1 MiB raw body with 413 Payload Too Large and inserts 0 DB rows", async () => {
    const db = createDatabase(":memory:");
    const app = createApp({ db, syncIngest: false });
    const { plaintextKey } = createApiKeyRecord(db, {
      workspaceId: LOCAL_OSS_WORKSPACE_ID,
      name: "size-cap-key",
      role: "owner",
    });

    try {
      const epRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${plaintextKey}`,
        },
        body: JSON.stringify({
          name: "Size Cap Endpoint",
          provider: "generic",
          targetUrl: "https://example.com/hook",
        }),
      });
      assert.equal(epRes.status, 201);
      const { endpoint, plaintextSigningSecret } = (await epRes.json()) as {
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
      };

      const oversizedBody = "x".repeat(1_048_577);
      const oversizedSig = signPayload("generic", oversizedBody, plaintextSigningSecret);

      const res = await app.request(`http://localhost/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [oversizedSig.headerName]: oversizedSig.headerValue,
        },
        body: oversizedBody,
      });
      assert.equal(res.status, 413);

      // Streamed chunked body without Content-Length exceeding 1 MiB
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array(600_000).fill(97));
          controller.enqueue(new Uint8Array(500_000).fill(98));
          controller.close();
        },
      });
      const streamedRes = await app.request(`http://localhost/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: stream,
        duplex: "half",
      } as RequestInit);
      assert.equal(streamedRes.status, 413);

      const evtCount = db.prepare("SELECT COUNT(*) AS cnt FROM webhook_events").get() as {
        cnt: number;
      };
      const jobCount = db.prepare("SELECT COUNT(*) AS cnt FROM delivery_jobs").get() as {
        cnt: number;
      };
      assert.equal(evtCount.cnt, 0);
      assert.equal(jobCount.cnt, 0);

      // Exact <= 1 MiB signed JSON succeeds
      const padding = "a".repeat(1_048_000);
      const exactBody = JSON.stringify({
        id: "evt_exact_1mb",
        event_type: "invoice.paid",
        customer_id: "cus_1mb",
        pad: padding,
      });
      assert.ok(Buffer.byteLength(exactBody, "utf8") <= 1_048_576);
      const exactSig = signPayload("generic", exactBody, plaintextSigningSecret);

      const okRes = await app.request(`http://localhost/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [exactSig.headerName]: exactSig.headerValue,
        },
        body: exactBody,
      });
      assert.equal(okRes.status, 202);
    } finally {
      db.close();
    }
  });

  it("3. enforces SSRF egress blocklist in strict mode on endpoint creation, replay, drift audit, and redirects with 0 fetches", async () => {
    // Unit checks for CIDR and IPv6 ranges
    for (const blocked of [
      "0.0.0.1",
      "10.0.0.5",
      "100.64.0.1",
      "127.0.0.1",
      "169.254.169.254",
      "172.16.5.4",
      "192.168.1.10",
      "224.0.0.1",
      "240.0.0.1",
      "::",
      "::1",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
    ]) {
      assert.equal(isBlockedIp(blocked), true, `Expected IP ${blocked} to be blocked`);
    }
    assert.equal(isBlockedIp("93.184.216.34"), false);
    assert.equal(isBlockedIp("2606:4700:4700::1111"), false);

    const dnsLookup = async (host: string): Promise<string[]> => {
      if (host === "rebind-private.example.com") {
        return ["10.0.0.5"];
      }
      if (host === "public-target.example.com") {
        return ["93.184.216.34"];
      }
      return ["93.184.216.34"];
    };

    let fetchCalls = 0;
    const mockFetch: typeof fetch = async (input) => {
      fetchCalls += 1;
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/redirect-to-meta")) {
        return new Response(null, {
          status: 302,
          headers: { Location: "http://169.254.169.254/latest/meta-data/" },
        });
      }
      return new Response(JSON.stringify({ entitlements: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    await assert.rejects(
      () =>
        validateOutboundUrl("http://169.254.169.254/latest/meta-data/", {
          egressMode: "strict",
          dnsLookup,
        }),
      EgressBlockedError,
    );

    await assert.rejects(
      () =>
        safeOutboundFetch(
          "https://public-target.example.com/redirect-to-meta",
          { method: "POST" },
          { egressMode: "strict", dnsLookup, fetcher: mockFetch },
        ),
      EgressBlockedError,
    );
    assert.equal(fetchCalls, 1);
    fetchCalls = 0;

    const db = createDatabase(":memory:");
    const app = createApp({
      db,
      egressMode: "strict",
      dnsLookup,
      fetcher: mockFetch,
    });
    const { plaintextKey } = createApiKeyRecord(db, {
      workspaceId: LOCAL_OSS_WORKSPACE_ID,
      name: "ssrf-test-key",
      role: "owner",
    });
    const authHeaders = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${plaintextKey}`,
    };

    try {
      const blockedUrls = [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:4521/demo/saas/webhook",
        "http://localhost:3000/webhooks",
        "https://rebind-private.example.com/hook",
      ];

      // Block on POST /api/endpoints targetUrl & snapshotUrl
      for (const badUrl of blockedUrls) {
        const resTarget = await app.request("http://localhost/api/endpoints", {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            name: "Blocked Target",
            provider: "stripe",
            targetUrl: badUrl,
          }),
        });
        assert.equal(resTarget.status, 403);

        const resSnapshot = await app.request("http://localhost/api/endpoints", {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            name: "Blocked Snapshot",
            provider: "stripe",
            targetUrl: "https://public-target.example.com/hook",
            snapshotUrl: badUrl,
          }),
        });
        assert.equal(resSnapshot.status, 403);
      }
      assert.equal(fetchCalls, 0);

      // Create valid public endpoint and ingest an event
      const okEpRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          name: "Public Endpoint",
          provider: "generic",
          targetUrl: "https://public-target.example.com/hook",
          snapshotUrl: "https://public-target.example.com/redirect-to-meta",
        }),
      });
      assert.equal(okEpRes.status, 201);
      const { endpoint, plaintextSigningSecret } = (await okEpRes.json()) as {
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
      };

      const rawBody = JSON.stringify(buildProviderPayload("generic"));
      const signed = signPayload("generic", rawBody, plaintextSigningSecret);
      const ingestRes = await app.request(`http://localhost/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [signed.headerName]: signed.headerValue,
        },
        body: rawBody,
      });
      assert.equal(ingestRes.status, 202);
      const { event } = (await ingestRes.json()) as { event: WebhookEventRecord };

      // Block SSRF targets on PATCH /api/endpoints/:id with 0 fetches
      fetchCalls = 0;
      for (const badUrl of blockedUrls) {
        const patchTargetRes = await app.request(
          `http://localhost/api/endpoints/${endpoint.id}`,
          {
            method: "PATCH",
            headers: authHeaders,
            body: JSON.stringify({ targetUrl: badUrl }),
          },
        );
        assert.equal(patchTargetRes.status, 403);
      }
      assert.equal(fetchCalls, 0);

      // Block SSRF targets on POST /api/events/:id/replay with 0 fetches
      fetchCalls = 0;
      for (const badUrl of blockedUrls) {
        const replayRes = await app.request(`http://localhost/api/events/${event.id}/replay`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ targetUrl: badUrl }),
        });
        assert.equal(replayRes.status, 403);
      }
      assert.equal(fetchCalls, 0);

      // Drift audit blocks 302 redirect on snapshotUrl in strict mode
      const redirectAuditRes = await app.request(
        `http://localhost/api/endpoints/${endpoint.id}/drift-audit`,
        {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({}),
        },
      );
      assert.equal(redirectAuditRes.status, 403);

      // Drift audit blocks private snapshotUrl stored directly in DB with 0 fetches
      fetchCalls = 0;
      db.prepare("UPDATE endpoints SET snapshot_url = ? WHERE id = ?").run(
        "https://rebind-private.example.com/snapshot",
        endpoint.id,
      );
      const ssrfAuditRes = await app.request(
        `http://localhost/api/endpoints/${endpoint.id}/drift-audit`,
        {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({}),
        },
      );
      assert.equal(ssrfAuditRes.status, 403);
      assert.equal(fetchCalls, 0);
    } finally {
      db.close();
    }
  });

  it("4. encrypts secrets with AES-256-GCM + AAD, masks GET responses, supports reveal-secret & 24h dual-secret rotation", async () => {
    const keyHex = randomBytes(32).toString("hex");
    const keyBase64 = randomBytes(32).toString("base64");
    assert.equal(resolveMasterKey(keyHex).length, 32);
    assert.equal(resolveMasterKey(keyBase64).length, 32);

    const envelope = encryptSecret("whsec_super_secret_1234", "ep_1:signing_secret", {
      masterKey: keyHex,
    });
    assert.match(envelope, /^v1:1:[^:]+:[^:]+:[^:]+:[^:]+:[^:]+:[^:]+$/);
    assert.equal(
      decryptSecret(envelope, "ep_1:signing_secret", { masterKey: keyHex }),
      "whsec_super_secret_1234",
    );

    // Wrong AAD fails cleanly
    assert.throws(() =>
      decryptSecret(envelope, "ep_2:signing_secret", { masterKey: keyHex }),
    );
    // Tampered ciphertext fails cleanly
    const parts = envelope.split(":");
    parts[7] = Buffer.from("tampered-cipher").toString("base64");
    assert.throws(() =>
      decryptSecret(parts.join(":"), "ep_1:signing_secret", { masterKey: keyHex }),
    );

    assert.equal(maskSecret("whsec_abcdef1234"), "whsec_••••1234");
    assert.equal(maskSecret("custom_secret_9876"), "••••9876");

    // Verify NODE_ENV=production throws when HOOKLEDGER_MASTER_KEY_V1 is absent
    const prevEnv = process.env.NODE_ENV;
    const prevKey = process.env.HOOKLEDGER_MASTER_KEY_V1;
    try {
      process.env.NODE_ENV = "production";
      delete process.env.HOOKLEDGER_MASTER_KEY_V1;
      assert.throws(() => resolveMasterKey(), /HOOKLEDGER_MASTER_KEY_V1/);
    } finally {
      if (prevEnv === undefined) {
        delete process.env.NODE_ENV;
      } else {
        process.env.NODE_ENV = prevEnv;
      }
      if (prevKey !== undefined) {
        process.env.HOOKLEDGER_MASTER_KEY_V1 = prevKey;
      }
    }

    // End-to-end API encryption, masking, reveal, and rotation
    const db = createDatabase(":memory:");
    const app = createApp({ db, masterKey: keyBase64 });
    const { plaintextKey } = createApiKeyRecord(db, {
      workspaceId: LOCAL_OSS_WORKSPACE_ID,
      name: "crypto-key",
      role: "owner",
    });
    const authHeaders = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${plaintextKey}`,
    };

    try {
      const oldSecret = "whsec_primary_old_1111";
      const snapshotToken = "tok_snap_secret_5555";
      const createRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          name: "Encrypted Endpoint",
          provider: "stripe",
          targetUrl: "https://example.com/webhooks",
          snapshotUrl: "https://example.com/snapshot",
          snapshotAuthToken: snapshotToken,
          signingSecret: oldSecret,
        }),
      });
      assert.equal(createRes.status, 201);
      const createJson = (await createRes.json()) as {
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
      };
      assert.equal(createJson.plaintextSigningSecret, oldSecret);
      assert.equal(createJson.endpoint.signingSecretMasked, "whsec_••••1111");
      assert.equal(createJson.endpoint.hasSnapshotAuthToken, true);
      assert.equal(
        (createJson.endpoint as unknown as Record<string, unknown>).signingSecret,
        undefined,
      );
      assert.equal(
        (createJson.endpoint as unknown as Record<string, unknown>).snapshotAuthToken,
        undefined,
      );

      // DB never stores plaintext secret or snapshotAuthToken
      const rawRow = db
        .prepare("SELECT * FROM endpoints WHERE id = ?")
        .get(createJson.endpoint.id) as {
        signing_secret: string;
        signing_secret_enc: string;
        snapshot_auth_token: string | null;
        snapshot_auth_token_enc: string;
      };
      assert.equal(rawRow.signing_secret, "");
      assert.ok(rawRow.signing_secret_enc.startsWith("v1:1:"));
      assert.equal(rawRow.snapshot_auth_token, null);
      assert.ok(rawRow.snapshot_auth_token_enc.startsWith("v1:1:"));

      // GET /api/endpoints masks all secrets
      const listRes = await app.request("http://localhost/api/endpoints", {
        headers: { Authorization: `Bearer ${plaintextKey}` },
      });
      assert.equal(listRes.status, 200);
      const listJson = (await listRes.json()) as { endpoints: EndpointPublicView[] };
      assert.equal(listJson.endpoints.length, 1);
      assert.equal(listJson.endpoints[0].signingSecretMasked, "whsec_••••1111");
      assert.equal(
        (listJson.endpoints[0] as unknown as Record<string, unknown>).signingSecret,
        undefined,
      );
      assert.equal(
        (listJson.endpoints[0] as unknown as Record<string, unknown>).snapshotAuthToken,
        undefined,
      );

      // Reveal secret returns plaintext
      const revealRes = await app.request(
        `http://localhost/api/endpoints/${createJson.endpoint.id}/reveal-secret`,
        { method: "POST", headers: { Authorization: `Bearer ${plaintextKey}` } },
      );
      assert.equal(revealRes.status, 200);
      const revealJson = (await revealRes.json()) as { id: string; signingSecret: string };
      assert.equal(revealJson.signingSecret, oldSecret);

      // Rotate secret with 24h overlap
      const newSecret = "whsec_rotated_new_2222";
      const rotateRes = await app.request(
        `http://localhost/api/endpoints/${createJson.endpoint.id}/rotate-secret`,
        {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ newSigningSecret: newSecret, overlapHours: 24 }),
        },
      );
      assert.equal(rotateRes.status, 200);
      const rotateJson = (await rotateRes.json()) as {
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
        secondaryExpiresAt: string;
      };
      assert.equal(rotateJson.plaintextSigningSecret, newSecret);
      assert.equal(rotateJson.endpoint.signingSecretMasked, "whsec_••••2222");
      assert.equal(rotateJson.endpoint.hasSecondarySecret, true);

      // During overlap window, BOTH old and new signatures are accepted!
      const bodyOld = JSON.stringify(
        buildProviderPayload("stripe", { providerEventId: "evt_rot_old_1" }),
      );
      const signedOld = signPayload("stripe", bodyOld, oldSecret);
      const resOld = await app.request(
        `http://localhost/ingest/${createJson.endpoint.ingestKey}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            [signedOld.headerName]: signedOld.headerValue,
          },
          body: bodyOld,
        },
      );
      assert.equal(resOld.status, 202);

      const bodyNew = JSON.stringify(
        buildProviderPayload("stripe", { providerEventId: "evt_rot_new_2" }),
      );
      const signedNew = signPayload("stripe", bodyNew, newSecret);
      const resNew = await app.request(
        `http://localhost/ingest/${createJson.endpoint.ingestKey}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            [signedNew.headerName]: signedNew.headerValue,
          },
          body: bodyNew,
        },
      );
      assert.equal(resNew.status, 202);

      // After rotation expiry passes, old secret is rejected while new secret still passes
      db.prepare("UPDATE endpoints SET secret_rotation_expires_at = ? WHERE id = ?").run(
        new Date(Date.now() - 60_000).toISOString(),
        createJson.endpoint.id,
      );
      const bodyExpired = JSON.stringify(
        buildProviderPayload("stripe", { providerEventId: "evt_rot_exp_3" }),
      );
      const signedExpired = signPayload("stripe", bodyExpired, oldSecret);
      const resExpired = await app.request(
        `http://localhost/ingest/${createJson.endpoint.ingestKey}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            [signedExpired.headerName]: signedExpired.headerValue,
          },
          body: bodyExpired,
        },
      );
      assert.equal(resExpired.status, 401);
    } finally {
      db.close();
    }
  });

  it("5. returns 202 Accepted in < 100ms when downstream sleeps 1500ms, retries failures, opens circuit breaker, and moves exhausted jobs to dead_letter", async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "hl-async-lat-"));
    const slowTarget = createServer((_req, res) => {
      setTimeout(() => {
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true }));
      }, 1500);
    });
    await new Promise<void>((resolve) => slowTarget.listen(0, "127.0.0.1", () => resolve()));
    const slowAddr = slowTarget.address() as AddressInfo;

    const serverInstance = await startServer({
      port: 0,
      hostname: "127.0.0.1",
      dbPath: path.join(tmpDir, "latency.db"),
    });

    try {
      const { plaintextKey: slowKey } = createApiKeyRecord(serverInstance.db, {
        workspaceId: LOCAL_OSS_WORKSPACE_ID,
        name: "slow-test-key",
        role: "owner",
      });
      const epRes = await fetch(`${serverInstance.baseUrl}/api/endpoints`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${slowKey}`,
        },
        body: JSON.stringify({
          name: "Slow Downstream",
          provider: "stripe",
          targetUrl: `http://127.0.0.1:${slowAddr.port}/slow`,
        }),
      });
      const { endpoint, plaintextSigningSecret } = (await epRes.json()) as {
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
      };

      const rawBody = JSON.stringify(
        buildProviderPayload("stripe", { providerEventId: "evt_slow_1" }),
      );
      const signed = signPayload("stripe", rawBody, plaintextSigningSecret);

      const started = performance.now();
      const ingestRes = await fetch(`${serverInstance.baseUrl}/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [signed.headerName]: signed.headerValue,
        },
        body: rawBody,
      });
      const elapsedMs = performance.now() - started;
      assert.equal(ingestRes.status, 202);
      assert.ok(elapsedMs < 100, `Expected 202 in < 100ms, took ${elapsedMs.toFixed(1)}ms`);

      const ingestJson = (await ingestRes.json()) as {
        event: WebhookEventRecord;
        job: DeliveryJobRecord;
      };
      assert.equal(ingestJson.event.deliveryStatus, "queued");
      assert.equal(ingestJson.job.status, "queued");
    } finally {
      await serverInstance.close();
      await new Promise<void>((resolve, reject) =>
        slowTarget.close((err) => (err ? reject(err) : resolve())),
      );
      rmSync(tmpDir, { recursive: true, force: true });
    }

    // Deterministic worker retry, circuit breaker, half-open recovery, and DLQ lifecycle
    const db = createDatabase(":memory:");
    let currentTimeMs = Date.now() + 10_000;
    let returnStatus = 500;
    let outboundCalls = 0;

    const mockFetcher: typeof fetch = async () => {
      outboundCalls += 1;
      if (outboundCalls === 1) {
        return new Response("Busy", { status: 429, headers: { "Retry-After": "3" } });
      }
      if (outboundCalls === 2) {
        return new Response("Unavailable", { status: 503, headers: { "Retry-After": "1" } });
      }
      return new Response(
        returnStatus === 200 ? JSON.stringify({ ok: true }) : "Downstream failure",
        { status: returnStatus },
      );
    };

    const worker = createDeliveryWorker({
      db,
      fetcher: mockFetcher,
      backoffScheduleMs: [1_000, 2_000, 4_000],
      disableJitter: true,
      maxAttempts: 3,
      circuitFailureThreshold: 2,
      circuitCooldownMs: 10_000,
      now: () => new Date(currentTimeMs),
    });

    // Separate app without background kick so worker.processNextJob() steps deterministically
    const idleWorker = createDeliveryWorker({
      db,
      maxAttempts: 3,
    });
    idleWorker.kick = () => {};

    try {
      const app = createApp({ db, worker: idleWorker });
      const { plaintextKey: cbKey } = createApiKeyRecord(db, {
        workspaceId: LOCAL_OSS_WORKSPACE_ID,
        name: "cb-test-key",
        role: "owner",
      });
      const epRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${cbKey}`,
        },
        body: JSON.stringify({
          name: "Worker CB Endpoint",
          provider: "generic",
          targetUrl: "https://example.com/hook",
        }),
      });
      const { endpoint, plaintextSigningSecret } = (await epRes.json()) as {
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
      };

      const rawBody1 = JSON.stringify(
        buildProviderPayload("generic", { providerEventId: "evt_dlq_1" }),
      );
      const signed1 = signPayload("generic", rawBody1, plaintextSigningSecret);
      const ing1 = await app.request(`http://localhost/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [signed1.headerName]: signed1.headerValue,
        },
        body: rawBody1,
      });
      assert.equal(ing1.status, 202);
      const ing1Json = (await ing1.json()) as {
        event: WebhookEventRecord;
        job: DeliveryJobRecord;
      };

      // Attempt 1 fails -> failed_retrying, consecutive_failures = 1, circuit stays closed
      assert.equal(await worker.processNextJob(), true);
      assert.equal(outboundCalls, 1);
      let epAfter = getEndpointById(db, endpoint.id)!;
      assert.equal(epAfter.circuitState, "closed");
      assert.equal(epAfter.consecutiveFailures, 1);
      let jobAfter = getDeliveryJobById(db, ing1Json.job.id)!;
      assert.equal(jobAfter.status, "failed_retrying");
      assert.equal(jobAfter.attemptCount, 1);

      // A throttled endpoint asked us to wait longer than the 1s local backoff.
      currentTimeMs += 2_999;
      assert.equal(await worker.processNextJob(), false);
      assert.equal(outboundCalls, 1);
      currentTimeMs += 1;
      assert.equal(await worker.processNextJob(), true);
      assert.equal(outboundCalls, 2);
      epAfter = getEndpointById(db, endpoint.id)!;
      assert.equal(epAfter.circuitState, "open");
      assert.equal(epAfter.consecutiveFailures, 2);
      assert.ok(epAfter.circuitOpenedAt);
      jobAfter = getDeliveryJobById(db, ing1Json.job.id)!;
      assert.equal(jobAfter.status, "failed_retrying");
      assert.equal(jobAfter.attemptCount, 2);

      // A 1s retry hint on the 503 must not shorten the local 2s backoff.
      assert.equal(jobAfter.nextRunAt, new Date(currentTimeMs + 2_000).toISOString());

      // Advance 2000ms (retry delay elapsed, but circuit cooldown 10_000ms NOT elapsed!)
      // Worker must reschedule job without calling outbound fetcher!
      currentTimeMs += 2_000;
      assert.equal(await worker.processNextJob(), false);
      assert.equal(outboundCalls, 2);

      // Advance past 10_000ms cooldown -> circuit transitions to half_open, 3rd attempt fails -> dead_letter!
      currentTimeMs += 10_000;
      assert.equal(await worker.processNextJob(), true);
      assert.equal(outboundCalls, 3);
      jobAfter = getDeliveryJobById(db, ing1Json.job.id)!;
      assert.equal(jobAfter.status, "dead_letter");
      assert.equal(jobAfter.attemptCount, 3);
      const eventAfter = getEventById(db, ing1Json.event.id)!;
      assert.equal(eventAfter.deliveryStatus, "dead_letter");
      epAfter = getEndpointById(db, endpoint.id)!;
      assert.equal(epAfter.circuitState, "open");

      // Enqueue a new event when downstream recovers; after cooldown, half_open succeeds and closes circuit!
      const rawBody2 = JSON.stringify(
        buildProviderPayload("generic", { providerEventId: "evt_recover_2" }),
      );
      const signed2 = signPayload("generic", rawBody2, plaintextSigningSecret);
      const ing2 = await app.request(`http://localhost/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [signed2.headerName]: signed2.headerValue,
        },
        body: rawBody2,
      });
      const ing2Json = (await ing2.json()) as {
        event: WebhookEventRecord;
        job: DeliveryJobRecord;
      };

      returnStatus = 200;
      currentTimeMs += 10_001;
      assert.equal(await worker.processNextJob(), true);
      assert.equal(outboundCalls, 4);
      const recoveredJob = getDeliveryJobById(db, ing2Json.job.id)!;
      assert.equal(recoveredJob.status, "succeeded");
      const recoveredEvent = getEventById(db, ing2Json.event.id)!;
      assert.equal(recoveredEvent.deliveryStatus, "delivered");
      epAfter = getEndpointById(db, endpoint.id)!;
      assert.equal(epAfter.circuitState, "closed");
      assert.equal(epAfter.consecutiveFailures, 0);
      assert.equal(epAfter.circuitOpenedAt, null);
    } finally {
      await worker.stop();
      db.close();
    }
  });

  it("6. ingests and verifies native Paddle-Signature (ts=...;h1=...) end-to-end", async () => {
    const db = createDatabase(":memory:");
    const deliveredBodies: string[] = [];
    const worker = createDeliveryWorker({
      db,
      fetcher: async (_url, init) => {
        deliveredBodies.push(String(init?.body ?? ""));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });
    const app = createApp({ db, worker });
    const { plaintextKey: paddleKey } = createApiKeyRecord(db, {
      workspaceId: LOCAL_OSS_WORKSPACE_ID,
      name: "paddle-test-key",
      role: "owner",
    });

    try {
      const epRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${paddleKey}`,
        },
        body: JSON.stringify({
          name: "Paddle Production",
          provider: "paddle",
          targetUrl: "https://example.com/paddle-hook",
        }),
      });
      assert.equal(epRes.status, 201);
      const { endpoint, plaintextSigningSecret } = (await epRes.json()) as {
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
      };

      const payload = buildProviderPayload("paddle", {
        providerEventId: "evt_paddle_native_1",
        customerId: "cus_paddle_99",
        customerEmail: "paddle@saas.dev",
        planId: "scale_monthly",
        amountCents: 9900,
      });
      const rawBody = JSON.stringify(payload);
      const signed = signPayload("paddle", rawBody, plaintextSigningSecret);
      assert.equal(signed.headerName, "Paddle-Signature");
      assert.match(signed.headerValue, /^ts=\d+;h1=[0-9a-f]{64}$/);

      const okRes = await app.request(`http://localhost/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [signed.headerName]: signed.headerValue,
        },
        body: rawBody,
      });
      assert.equal(okRes.status, 202);
      const okJson = (await okRes.json()) as {
        event: WebhookEventRecord;
        job: DeliveryJobRecord;
      };
      assert.equal(okJson.event.signatureValid, true);
      assert.ok(okJson.event.providerCreatedAt);

      await worker.drainDueJobs();
      assert.equal(deliveredBodies.length, 1);
      assert.equal(deliveredBodies[0], rawBody);

      const detailRes = await app.request(`http://localhost/api/events/${okJson.event.id}`, {
        headers: { Authorization: `Bearer ${paddleKey}` },
      });
      const detailJson = (await detailRes.json()) as {
        event: WebhookEventRecord;
        attempts: DeliveryAttemptRecord[];
        deliveryJob: DeliveryJobRecord;
      };
      assert.equal(detailJson.event.deliveryStatus, "delivered");
      assert.equal(detailJson.attempts.length, 1);
      assert.equal(detailJson.deliveryJob.status, "succeeded");

      // Expired Paddle-Signature timestamp returns 401
      const staleTs = Math.floor(Date.now() / 1000) - 600;
      const staleSigned = signPayload("paddle", rawBody, plaintextSigningSecret, staleTs);
      const staleRes = await app.request(`http://localhost/ingest/${endpoint.ingestKey}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [staleSigned.headerName]: staleSigned.headerValue,
        },
        body: rawBody,
      });
      assert.equal(staleRes.status, 401);
    } finally {
      await worker.stop();
      db.close();
    }
  });
});

it("interprets bounded Retry-After delays and HTTP dates, ignoring malformed values", () => {
  const now = new Date("2026-12-01T00:00:00Z");
  assert.equal(retryAfterDelayMs("120", now), 120_000);
  assert.equal(retryAfterDelayMs("Tue, 01 Dec 2026 00:01:00 GMT", now), 60_000);
  assert.equal(retryAfterDelayMs("999999999", now), 86_400_000);
  for (const bad of [null, "Mon, 30 Nov 2026 00:00:00 GMT", "-1", "0.5", "tomorrow", "1000ms"]) {
    assert.equal(retryAfterDelayMs(bad, now), 0);
  }
});
