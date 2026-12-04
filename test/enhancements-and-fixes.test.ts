import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import type { AddressInfo } from "node:net";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import { dispatchSingleAlertChannel } from "../src/server/alerts.ts";
import { createApp } from "../src/server/app.ts";
import {
  createDatabase,
  getAlertChannelRowByIdForWorkspace,
  mapEndpointRow,
  type EndpointSqlRow,
} from "../src/server/db.ts";
import { startServer } from "../src/server/index.ts";
import { buildProviderPayload, signPayload } from "../src/server/providers.ts";
import { createDeliveryWorker } from "../src/server/worker.ts";
import type {
  AlertChannelPublicView,
  BulkReplayResult,
  DriftAuditRecord,
  EndpointPublicView,
  TunnelSessionRecord,
  WebhookEventRecord,
} from "../src/shared/types.ts";

function insertSignedEvent(
  db: DatabaseSync,
  endpoint: EndpointPublicView,
  providerEventId: string,
  customerId: string,
  deliveryStatus: "failed" | "dead_letter",
): { id: string } {
  const id = `evt_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
  const rawBody = JSON.stringify(
    buildProviderPayload("stripe", {
      providerEventId,
      eventType: "invoice.paid",
      customerId,
      customerEmail: `${customerId}@acme.test`,
      planId: "pro_monthly",
      billingStatus: "active",
      amountCents: 4900,
    }),
  );
  const createdAt = new Date().toISOString();
  db.prepare(
    `INSERT INTO webhook_events (
      id, endpoint_id, provider, provider_event_id, provider_created_at,
      event_type, signature_valid, is_duplicate, customer_email, customer_id,
      subscription_id, plan_id, billing_status, amount_cents, currency,
      headers_json, raw_body, delivery_status, created_at
    ) VALUES (?, ?, 'stripe', ?, ?, 'invoice.paid', 1, 0, ?, ?, ?, 'pro_monthly', 'active', 4900, 'usd', ?, ?, ?, ?)`,
  ).run(
    id,
    endpoint.id,
    providerEventId,
    createdAt,
    `${customerId}@acme.test`,
    customerId,
    `sub_${customerId}`,
    JSON.stringify({ "content-type": "application/json" }),
    rawBody,
    deliveryStatus,
    createdAt,
  );
  return { id };
}

describe("v1.0.2 Hardening, Enhancements & Fixes Verification", () => {
  it("serves package.json version on /api/health & /healthz, returns 426 on non-WS /ws/*, and blocks /api/demo/seed in strict egress", async () => {
    const pkg = JSON.parse(
      readFileSync(path.resolve(import.meta.dirname, "../package.json"), "utf8"),
    ) as { version: string };
    const db = createDatabase(":memory:");
    try {
      const app = createApp({
        db,
        authMode: "none",
        egressMode: "strict",
      });

      const apiHealth = await app.request("http://localhost/api/health");
      assert.equal(apiHealth.status, 200);
      const apiBody = (await apiHealth.json()) as { ok: boolean; service: string; version: string };
      assert.equal(apiBody.ok, true);
      assert.equal(apiBody.service, "hookledger");
      assert.equal(apiBody.version, pkg.version);

      const healthz = await app.request("http://localhost/healthz");
      assert.equal(healthz.status, 200);
      const hzBody = (await healthz.json()) as { ok: boolean; service: string; version: string };
      assert.equal(hzBody.ok, true);
      assert.equal(hzBody.service, "hookledger");
      assert.equal(hzBody.version, pkg.version);

      const wsUpgradeReq = await app.request("http://localhost/ws/tunnel/ep_non_ws");
      assert.equal(wsUpgradeReq.status, 426);
      assert.match(wsUpgradeReq.headers.get("content-type") ?? "", /application\/json/);
      const wsErr = (await wsUpgradeReq.json()) as { error: string };
      assert.match(wsErr.error, /WebSocket upgrade required/i);

      const strictSeed = await app.request("http://localhost/api/demo/seed", {
        method: "POST",
      });
      assert.equal(strictSeed.status, 403);
      const errBody = (await strictSeed.json()) as { error: string };
      assert.match(errBody.error, /strict/i);

      const epCount = db.prepare("SELECT COUNT(*) AS cnt FROM endpoints").get() as { cnt: number };
      assert.equal(epCount.cnt, 0);
    } finally {
      db.close();
    }
  });

  it("sends Resend magic sign-in emails with HOOKLEDGER_EMAIL_FROM & HOOKLEDGER_APP_URL and uses HOOKLEDGER_EMAIL_FROM for email alerts", async () => {
    const db = createDatabase(":memory:");
    const resendCalls: Array<{ url: string; auth: string | null; payload: Record<string, unknown> }> =
      [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = new Headers(init?.headers);
      resendCalls.push({
        url,
        auth: headers.get("authorization"),
        payload: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
      });
      return new Response(JSON.stringify({ id: "email_123" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const prevEnv = {
      NODE_ENV: process.env.NODE_ENV,
      RESEND_API_KEY: process.env.RESEND_API_KEY,
      HOOKLEDGER_EMAIL_FROM: process.env.HOOKLEDGER_EMAIL_FROM,
      HOOKLEDGER_APP_URL: process.env.HOOKLEDGER_APP_URL,
      HOOKLEDGER_MASTER_KEY_V1: process.env.HOOKLEDGER_MASTER_KEY_V1,
    };

    try {
      process.env.NODE_ENV = "production";
      process.env.HOOKLEDGER_MASTER_KEY_V1 =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
      process.env.RESEND_API_KEY = "re_test_hookledger_1";
      process.env.HOOKLEDGER_EMAIL_FROM = "HookLedger Ops <ops@hookledger.dev>";
      process.env.HOOKLEDGER_APP_URL = "https://hooks.acme.dev/";

      const app = createApp({
        db,
        authMode: "required",
        fetcher: mockFetch,
      });

      const reqRes = await app.request("http://localhost/api/auth/request-link", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "founder@acme.dev" }),
      });
      assert.equal(reqRes.status, 200);
      const reqJson = (await reqRes.json()) as {
        ok: boolean;
        emailDelivered: boolean;
        devToken?: string;
      };
      assert.equal(reqJson.ok, true);
      assert.equal(reqJson.emailDelivered, true);
      assert.equal(reqJson.devToken, undefined);

      assert.equal(resendCalls.length, 1);
      assert.equal(resendCalls[0]!.url, "https://api.resend.com/emails");
      assert.equal(resendCalls[0]!.auth, "Bearer re_test_hookledger_1");
      assert.equal(resendCalls[0]!.payload.from, "HookLedger Ops <ops@hookledger.dev>");
      assert.deepEqual(resendCalls[0]!.payload.to, ["founder@acme.dev"]);
      const textBody = String(resendCalls[0]!.payload.text ?? "");
      assert.match(textBody, /https:\/\/hooks\.acme\.dev\/\?magicToken=ml_/);

      // Extract token from magic link URL and verify session works
      const tokenMatch = /\?magicToken=([^\s]+)/.exec(textBody);
      assert.ok(tokenMatch?.[1]);
      const verifyRes = await app.request("http://localhost/api/auth/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: decodeURIComponent(tokenMatch[1]) }),
      });
      assert.equal(verifyRes.status, 200);
      const verifyJson = (await verifyRes.json()) as { workspace: { id: string } };
      const cookie = (verifyRes.headers.get("set-cookie") ?? "").split(";")[0] ?? "";

      // Create email alert channel and dispatch directly
      const achRes = await app.request("http://localhost/api/alert-channels", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          kind: "email",
          label: "Finance Oncall",
          target: "billing@acme.dev",
        }),
      });
      assert.equal(achRes.status, 201);
      const { channel } = (await achRes.json()) as { channel: AlertChannelPublicView };
      const channelRow = getAlertChannelRowByIdForWorkspace(
        db,
        channel.id,
        verifyJson.workspace.id,
      );
      assert.ok(channelRow);

      const delivery = await dispatchSingleAlertChannel(
        db,
        channelRow,
        {
          eventKind: "drift_detected",
          workspaceId: verifyJson.workspace.id,
          severity: "critical",
          title: "Drift Alert",
          summary: "1 customer drifted",
        },
        { fetcher: mockFetch },
      );
      assert.equal(delivery.status, "sent");
      assert.equal(resendCalls.length, 2);
      assert.equal(resendCalls[1]!.payload.from, "HookLedger Ops <ops@hookledger.dev>");
    } finally {
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) {
          delete process.env[k];
        } else {
          process.env[k] = v;
        }
      }
      db.close();
    }
  });

  it("closes open circuit breakers on manual replay and resets open -> half_open on bulk replay", async () => {
    const db = createDatabase(":memory:");
    const mockFetch: typeof fetch = async () => new Response("ok", { status: 200 });

    try {
      const worker = createDeliveryWorker({
        db,
        fetcher: mockFetch,
        egressMode: "permissive",
      });
      const app = createApp({
        db,
        authMode: "none",
        egressMode: "permissive",
        fetcher: mockFetch,
        worker,
        syncIngest: false,
      });

      const epRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Circuit Recovery EP",
          provider: "stripe",
          targetUrl: "https://app.acme.test/hooks",
        }),
      });
      assert.equal(epRes.status, 201);
      const { endpoint } = (await epRes.json()) as { endpoint: EndpointPublicView };

      const ev1 = insertSignedEvent(db, endpoint, "evt_circ_1", "cus_circ_1", "failed");
      const ev2 = insertSignedEvent(db, endpoint, "evt_circ_2", "cus_circ_2", "dead_letter");

      // Simulate open circuit breaker with active 5-minute cooldown
      const nowIso = new Date().toISOString();
      db.prepare(
        "UPDATE endpoints SET circuit_state = 'open', consecutive_failures = 10, circuit_opened_at = ? WHERE id = ?",
      ).run(nowIso, endpoint.id);

      // Manual replay of ev1 succeeds -> circuit breaker closes immediately
      const manualReplay = await app.request(`http://localhost/api/events/${ev1.id}/replay`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ triggerSource: "manual" }),
      });
      assert.equal(manualReplay.status, 200);

      const afterManual = mapEndpointRow(
        db.prepare("SELECT * FROM endpoints WHERE id = ?").get(endpoint.id) as unknown as EndpointSqlRow,
      );
      assert.equal(afterManual.circuitState, "closed");
      assert.equal(afterManual.consecutiveFailures, 0);

      // Trip circuit open again, then trigger bulk replay for dead_letter ev2
      db.prepare(
        "UPDATE endpoints SET circuit_state = 'open', consecutive_failures = 10, circuit_opened_at = ? WHERE id = ?",
      ).run(nowIso, endpoint.id);

      const bulkRes = await app.request("http://localhost/api/events/bulk-replay", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          endpointId: endpoint.id,
          statuses: ["dead_letter"],
          staggerMs: 0,
        }),
      });
      assert.equal(bulkRes.status, 202);
      const bulkJson = (await bulkRes.json()) as BulkReplayResult;
      assert.equal(bulkJson.enqueuedCount, 1);

      const midBulk = mapEndpointRow(
        db.prepare("SELECT * FROM endpoints WHERE id = ?").get(endpoint.id) as unknown as EndpointSqlRow,
      );
      assert.equal(midBulk.circuitState, "half_open");

      // Worker immediately drains ev2 without waiting 5m cooldown, closing circuit on 200 OK
      const drained = await worker.drainDueJobs();
      assert.equal(drained, 1);
      const afterDrain = mapEndpointRow(
        db.prepare("SELECT * FROM endpoints WHERE id = ?").get(endpoint.id) as unknown as EndpointSqlRow,
      );
      assert.equal(afterDrain.circuitState, "closed");
    } finally {
      db.close();
    }
  });

  it("filters GET /api/tunnels by endpointId, marks drift_items healed on ws_tunnel heal replay, and runs executable src/cli.ts", async () => {
    const received: string[] = [];
    const localServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        received.push(Buffer.concat(chunks).toString("utf8"));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => localServer.listen(0, "127.0.0.1", resolve));
    const localAddr = localServer.address() as AddressInfo;
    const localUrl = `http://127.0.0.1:${localAddr.port}/webhooks`;

    const srv = await startServer({
      port: 0,
      hostname: "127.0.0.1",
      dbPath: ":memory:",
      authMode: "none",
      egressMode: "permissive",
    });

    let ws: WebSocket | null = null;
    try {
      const createEp = async (name: string, secret: string): Promise<EndpointPublicView> => {
        const res = await fetch(`${srv.baseUrl}/api/endpoints`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name,
            provider: "stripe",
            targetUrl: localUrl,
            signingSecret: secret,
          }),
        });
        assert.equal(res.status, 201);
        const data = (await res.json()) as { endpoint: EndpointPublicView };
        return data.endpoint;
      };

      const ep1 = await createEp("Tunnel Primary", "whsec_tun_p1");
      const ep2 = await createEp("Tunnel Secondary", "whsec_tun_p2");

      // Connect WebSocket client for ep1 and echo deliver_request -> localServer
      const wsUrl = `${srv.baseUrl.replace(/^http:/, "ws:")}/ws/tunnel/${ep1.id}`;
      ws = new WebSocket(wsUrl);
      await new Promise<void>((resolve, reject) => {
        ws!.addEventListener("open", () => {
          ws!.send(JSON.stringify({ type: "auth", localTargetUrl: localUrl }));
        });
        ws!.addEventListener("message", async (evt) => {
          const msg = JSON.parse(String(evt.data)) as Record<string, unknown>;
          if (msg.type === "ready") {
            resolve();
            return;
          }
          if (msg.type === "deliver_request") {
            const localRes = await fetch(localUrl, {
              method: "POST",
              headers: (msg.headers as Record<string, string>) ?? {},
              body: String(msg.rawBody ?? ""),
            });
            ws!.send(
              JSON.stringify({
                type: "deliver_response",
                requestId: msg.requestId,
                httpStatus: localRes.status,
                ok: localRes.ok,
                latencyMs: 5,
                responseBody: await localRes.text(),
                errorMessage: null,
              }),
            );
          }
        });
        ws!.addEventListener("error", () => reject(new Error("WebSocket error")));
      });

      const ep1Tunnels = (await (
        await fetch(`${srv.baseUrl}/api/tunnels?endpointId=${ep1.id}`)
      ).json()) as { tunnels: TunnelSessionRecord[] };
      assert.equal(ep1Tunnels.tunnels.length, 1);
      assert.equal(ep1Tunnels.tunnels[0]!.endpointId, ep1.id);

      const ep2Tunnels = (await (
        await fetch(`${srv.baseUrl}/api/tunnels?endpointId=${ep2.id}`)
      ).json()) as { tunnels: TunnelSessionRecord[] };
      assert.equal(ep2Tunnels.tunnels.length, 0);

      // Ingest paid event and run drift audit showing paid_missing_access
      const rawBody = JSON.stringify(
        buildProviderPayload("stripe", {
          providerEventId: "evt_tun_heal_1",
          eventType: "invoice.paid",
          customerId: "cus_tun_heal_1",
          customerEmail: "tun-heal@acme.test",
          planId: "pro",
          billingStatus: "active",
          amountCents: 4900,
        }),
      );
      const sig = signPayload("stripe", rawBody, "whsec_tun_p1");
      const ingRes = await fetch(`${srv.baseUrl}/ingest/${ep1.ingestKey}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", [sig.headerName]: sig.headerValue },
        body: rawBody,
      });
      assert.equal(ingRes.status, 202);
      const { event } = (await ingRes.json()) as { event: WebhookEventRecord };

      const auditRes = await fetch(`${srv.baseUrl}/api/endpoints/${ep1.id}/drift-audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          appSnapshot: [
            {
              customerId: "cus_tun_heal_1",
              customerEmail: "tun-heal@acme.test",
              planId: "free",
              status: "free",
            },
          ],
        }),
      });
      assert.equal(auditRes.status, 200);
      const { audit } = (await auditRes.json()) as { audit: DriftAuditRecord };
      assert.equal(audit.churnRiskCount, 1);

      // Replay via ws_tunnel with triggerSource: "heal"
      const healRes = await fetch(`${srv.baseUrl}/api/events/${event.id}/replay`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ channel: "ws_tunnel", triggerSource: "heal" }),
      });
      assert.equal(healRes.status, 200);

      const driftRow = srv.db
        .prepare("SELECT healed_at FROM drift_items WHERE latest_event_id = ?")
        .get(event.id) as { healed_at: string | null } | undefined;
      assert.ok(driftRow?.healed_at, "ws_tunnel heal replay should mark drift_items.healed_at");
      assert.ok(received.length >= 1);

      // Executable bin ./src/cli.ts --help check
      const cliBinPath = path.resolve(import.meta.dirname, "../src/cli.ts");
      const helpResult = await new Promise<{ code: number | null; stdout: string }>((resolve) => {
        const child = spawn(cliBinPath, ["--help"], { stdio: ["ignore", "pipe", "pipe"] });
        let stdout = "";
        child.stdout.on("data", (d) => (stdout += String(d)));
        child.once("exit", (code) => resolve({ code, stdout }));
      });
      assert.equal(helpResult.code, 0);
      assert.match(helpResult.stdout, /hookledger listen/);
    } finally {
      ws?.close();
      await srv.close();
      await new Promise<void>((resolve) => localServer.close(() => resolve()));
    }
  });

  it("closes WebSocket tunnel with 1009 when fragmented frames exceed 2 MiB", async () => {
    function buildMaskedWsFrame(fin: boolean, opcode: number, payload: Buffer): Buffer {
      const len = payload.length;
      let header: Buffer;
      if (len < 126) {
        header = Buffer.allocUnsafe(2);
        header[0] = (fin ? 0x80 : 0) | (opcode & 0x0f);
        header[1] = 0x80 | len;
      } else if (len < 65_536) {
        header = Buffer.allocUnsafe(4);
        header[0] = (fin ? 0x80 : 0) | (opcode & 0x0f);
        header[1] = 0x80 | 126;
        header.writeUInt16BE(len, 2);
      } else {
        header = Buffer.allocUnsafe(10);
        header[0] = (fin ? 0x80 : 0) | (opcode & 0x0f);
        header[1] = 0x80 | 127;
        header.writeBigUInt64BE(BigInt(len), 2);
      }
      const mask = randomBytes(4);
      const masked = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i += 1) {
        masked[i] = payload[i]! ^ mask[i % 4]!;
      }
      return Buffer.concat([header, mask, masked]);
    }

    const srv = await startServer({
      port: 0,
      hostname: "127.0.0.1",
      dbPath: ":memory:",
      authMode: "none",
      egressMode: "permissive",
    });

    try {
      const epRes = await fetch(`${srv.baseUrl}/api/endpoints`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Fragment Bound Endpoint",
          provider: "stripe",
          targetUrl: "http://127.0.0.1:3999/hooks",
        }),
      });
      assert.equal(epRes.status, 201);
      const { endpoint } = (await epRes.json()) as { endpoint: EndpointPublicView };

      const closeResult = await new Promise<{ closeCode: number | null; closeReason: string }>(
        (resolve, reject) => {
          const sock = net.connect(srv.port, "127.0.0.1");
          let handshakeDone = false;
          let recvBuf: Buffer = Buffer.alloc(0);

          const timer = setTimeout(() => {
            sock.destroy();
            reject(new Error("Timed out waiting for 1009 close frame"));
          }, 5000);

          sock.on("connect", () => {
            const wsKey = randomBytes(16).toString("base64");
            sock.write(
              [
                `GET /ws/tunnel/${endpoint.id} HTTP/1.1`,
                `Host: 127.0.0.1:${srv.port}`,
                "Upgrade: websocket",
                "Connection: Upgrade",
                `Sec-WebSocket-Key: ${wsKey}`,
                "Sec-WebSocket-Version: 13",
                "",
                "",
              ].join("\r\n"),
            );
          });

          sock.on("data", (chunk) => {
            recvBuf = Buffer.concat([recvBuf, chunk]);
            if (!handshakeDone) {
              const marker = recvBuf.indexOf("\r\n\r\n");
              if (marker === -1) return;
              const headers = recvBuf.subarray(0, marker).toString("utf8");
              if (!headers.includes("101 Switching Protocols")) {
                clearTimeout(timer);
                reject(new Error(`Unexpected handshake response: ${headers}`));
                return;
              }
              handshakeDone = true;
              recvBuf = recvBuf.subarray(marker + 4);

              // Send three 800 KiB fragmented frames (2.4 MiB > 2 MiB limit)
              const fragPayload = Buffer.alloc(800 * 1024, 0x61);
              sock.write(buildMaskedWsFrame(false, 0x1, fragPayload));
              sock.write(buildMaskedWsFrame(false, 0x0, fragPayload));
              sock.write(buildMaskedWsFrame(false, 0x0, fragPayload));
            }

            if (handshakeDone && recvBuf.length >= 2) {
              const b0 = recvBuf[0]!;
              const b1 = recvBuf[1]!;
              const opcode = b0 & 0x0f;
              const payloadLen = b1 & 0x7f;
              if (opcode === 0x8 && recvBuf.length >= 2 + payloadLen && payloadLen >= 2) {
                const payload = recvBuf.subarray(2, 2 + payloadLen);
                const closeCode = payload.readUInt16BE(0);
                const closeReason = payload.subarray(2).toString("utf8");
                clearTimeout(timer);
                sock.end();
                resolve({ closeCode, closeReason });
              }
            }
          });

          sock.on("error", (err) => {
            clearTimeout(timer);
            reject(err);
          });
        },
      );

      assert.equal(closeResult.closeCode, 1009);
      assert.match(closeResult.closeReason, /Frame too large/i);
    } finally {
      await srv.close();
    }
  });
});
