import assert from "node:assert/strict";
import { spawn } from "node:child_process";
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
  EndpointPublicView,
  TunnelSessionRecord,
  WebhookEventRecord,
} from "../src/shared/types.ts";

async function loginCookie(baseUrl: string, email: string): Promise<string> {
  const reqRes = await fetch(`${baseUrl}/api/auth/request-link`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  assert.equal(reqRes.status, 200);
  const { devToken } = (await reqRes.json()) as { devToken: string };

  const verifyRes = await fetch(`${baseUrl}/api/auth/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: devToken }),
  });
  assert.equal(verifyRes.status, 200);
  const setCookie = verifyRes.headers.get("set-cookie");
  assert.ok(setCookie);
  return setCookie.split(";")[0] ?? "";
}

async function createApiKeyOverHttp(
  baseUrl: string,
  cookie: string,
  name: string,
  role: "owner" | "member" | "readonly",
): Promise<string> {
  const res = await fetch(`${baseUrl}/api/api-keys`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: cookie,
      Origin: baseUrl,
    },
    body: JSON.stringify({ name, role }),
  });
  assert.equal(res.status, 201);
  const data = (await res.json()) as { plaintextKey: string };
  assert.ok(data.plaintextKey.startsWith("hl_key_"));
  return data.plaintextKey;
}

describe("WebSocket CLI Tunnel & CLI listen", () => {
  let tmpDir: string;
  let serverInstance: Awaited<ReturnType<typeof startServer>>;
  let localServer: ReturnType<typeof createServer>;
  let localUrl: string;
  let sessionCookieA: string;
  let sessionCookieB: string;
  let apiKeyA: string;
  let readonlyKeyA: string;
  let apiKeyB: string;
  const localReceived: Array<{
    headers: Record<string, string | string[] | undefined>;
    rawBody: string;
  }> = [];

  before(async () => {
    tmpDir = mkdtempSync(path.join(os.tmpdir(), "hookledger-tunnel-test-"));
    localServer = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        localReceived.push({
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString("utf8"),
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ receivedViaTunnel: true }));
      });
    });

    await new Promise<void>((resolve) => {
      localServer.listen(0, "127.0.0.1", () => resolve());
    });
    const localAddr = localServer.address() as AddressInfo;
    localUrl = `http://127.0.0.1:${localAddr.port}/webhooks/stripe`;

    serverInstance = await startServer({
      port: 0,
      dbPath: path.join(tmpDir, "tunnel.db"),
      egressMode: "permissive",
      syncIngest: true,
    });

    sessionCookieA = await loginCookie(serverInstance.baseUrl, "tunnel-a@hookledger.test");
    sessionCookieB = await loginCookie(serverInstance.baseUrl, "tunnel-b@hookledger.test");
    apiKeyA = await createApiKeyOverHttp(serverInstance.baseUrl, sessionCookieA, "dev-cli-a", "member");
    readonlyKeyA = await createApiKeyOverHttp(serverInstance.baseUrl, sessionCookieA, "ro-cli-a", "readonly");
    apiKeyB = await createApiKeyOverHttp(serverInstance.baseUrl, sessionCookieB, "dev-cli-b", "member");
  });

  after(async () => {
    await serverInstance.close();
    await new Promise<void>((resolve) => localServer.close(() => resolve()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("rejects unauthorized, readonly, and cross-workspace tunnel handshakes and returns 409 when disconnected", async () => {
    const createRes = await fetch(`${serverInstance.baseUrl}/api/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: sessionCookieA,
        Origin: serverInstance.baseUrl,
      },
      body: JSON.stringify({
        name: "Tunnel Test Endpoint",
        provider: "stripe",
        targetUrl: localUrl,
        signingSecret: "whsec_tunnel_test_1",
      }),
    });
    assert.equal(createRes.status, 201);
    const { endpoint } = (await createRes.json()) as { endpoint: EndpointPublicView };

    const rawBody = JSON.stringify(
      buildProviderPayload("stripe", {
        providerEventId: "evt_tunnel_409",
        eventType: "invoice.paid",
        customerId: "cus_tunnel_1",
        customerEmail: "tun@acme.test",
        planId: "pro",
        billingStatus: "active",
        amountCents: 4900,
      }),
    );
    const sig = signPayload("stripe", rawBody, "whsec_tunnel_test_1");
    const ingestRes = await fetch(`${serverInstance.baseUrl}/ingest/${endpoint.ingestKey}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [sig.headerName]: sig.headerValue,
      },
      body: rawBody,
    });
    assert.equal(ingestRes.status, 202);
    const { event } = (await ingestRes.json()) as { event: WebhookEventRecord };

    // Replay over tunnel when no client is connected -> 409 Conflict
    const noTunnelRes = await fetch(
      `${serverInstance.baseUrl}/api/events/${event.id}/replay`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKeyA}`,
        },
        body: JSON.stringify({ channel: "ws_tunnel" }),
      },
    );
    assert.equal(noTunnelRes.status, 409);

    const wsBase = serverInstance.baseUrl.replace(/^http/, "ws");
    const wsUrl = `${wsBase}/ws/tunnel/${endpoint.id}`;

    // Reject missing key, readonly key, and cross-workspace key
    for (const [label, key, expectedCode] of [
      ["missing", undefined, 4001],
      ["readonly", readonlyKeyA, 4003],
      ["cross-tenant", apiKeyB, 4004],
    ] as const) {
      const closeInfo = await new Promise<{ code: number; errType: string }>((resolve, reject) => {
        const ws = new WebSocket(wsUrl);
        let errType = "";
        const timer = setTimeout(() => reject(new Error(`${label} test timed out`)), 5000);
        ws.addEventListener("open", () => {
          ws.send(JSON.stringify({ type: "auth", apiKey: key, localTargetUrl: localUrl }));
        });
        ws.addEventListener("message", (evt) => {
          const msg = JSON.parse(String(evt.data)) as { type: string };
          if (msg.type === "error") errType = msg.type;
        });
        ws.addEventListener("close", (evt) => {
          clearTimeout(timer);
          resolve({ code: evt.code, errType });
        });
      });
      assert.equal(closeInfo.errType, "error", `${label} should emit error frame`);
      assert.equal(closeInfo.code, expectedCode, `${label} close code`);
    }
  });

  it("streams raw webhook bytes and headers end-to-end via `node src/cli.ts listen --once`", async () => {
    const createRes = await fetch(`${serverInstance.baseUrl}/api/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: sessionCookieA,
        Origin: serverInstance.baseUrl,
      },
      body: JSON.stringify({
        name: "CLI Listen E2E Endpoint",
        provider: "stripe",
        targetUrl: localUrl,
        signingSecret: "whsec_cli_listen_1",
      }),
    });
    assert.equal(createRes.status, 201);
    const { endpoint } = (await createRes.json()) as { endpoint: EndpointPublicView };

    const rawBody = JSON.stringify(
      buildProviderPayload("stripe", {
        providerEventId: "evt_cli_tunnel_e2e_1",
        eventType: "customer.subscription.updated",
        customerId: "cus_cli_tun_1",
        customerEmail: "cli-tun@acme.test",
        planId: "scale",
        billingStatus: "active",
        amountCents: 2900,
      }),
    );
    const sig = signPayload("stripe", rawBody, "whsec_cli_listen_1");

    const ingestRes = await fetch(`${serverInstance.baseUrl}/ingest/${endpoint.ingestKey}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [sig.headerName]: sig.headerValue,
      },
      body: rawBody,
    });
    assert.equal(ingestRes.status, 202);
    const { event } = (await ingestRes.json()) as { event: WebhookEventRecord };

    const countBefore = localReceived.length;
    const cliPath = path.resolve(import.meta.dirname, "../src/cli.ts");
    const child = spawn(
      process.execPath,
      [
        cliPath,
        "listen",
        endpoint.id,
        "--to",
        localUrl,
        "--server",
        serverInstance.baseUrl,
        "--api-key",
        apiKeyA,
        "--once",
        "--json",
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );

    const readyPromise = new Promise<void>((resolve, reject) => {
      let stdoutAcc = "";
      let stderrAcc = "";
      const timer = setTimeout(
        () => reject(new Error(`CLI listen timed out waiting for ready. stdout=${stdoutAcc} stderr=${stderrAcc}`)),
        8000,
      );
      child.stdout.on("data", (chunk: Buffer) => {
        stdoutAcc += chunk.toString("utf8");
        if (stdoutAcc.includes('"type":"ready"')) {
          clearTimeout(timer);
          resolve();
        }
      });
      child.stderr.on("data", (chunk: Buffer) => {
        stderrAcc += chunk.toString("utf8");
      });
      child.once("exit", (code) => {
        if (!stdoutAcc.includes('"type":"ready"')) {
          clearTimeout(timer);
          reject(new Error(`CLI exited early with code ${code}: ${stderrAcc}`));
        }
      });
    });

    await readyPromise;

    const tunnelsRes = await fetch(`${serverInstance.baseUrl}/api/tunnels`, {
      headers: { Authorization: `Bearer ${apiKeyA}` },
    });
    assert.equal(tunnelsRes.status, 200);
    const tunnelsData = (await tunnelsRes.json()) as { tunnels: TunnelSessionRecord[] };
    assert.ok(tunnelsData.tunnels.some((t) => t.endpointId === endpoint.id && t.status === "connected"));

    const replayRes = await fetch(
      `${serverInstance.baseUrl}/api/events/${event.id}/replay`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKeyA}`,
        },
        body: JSON.stringify({
          channel: "ws_tunnel",
          triggerSource: "tunnel_replay",
        }),
      },
    );
    assert.equal(replayRes.status, 200);
    const replayData = (await replayRes.json()) as {
      ok: boolean;
      attempt: DeliveryAttemptRecord;
    };
    assert.equal(replayData.ok, true);
    assert.equal(replayData.attempt.deliveryChannel, "ws_tunnel");
    assert.equal(replayData.attempt.httpStatus, 200);

    const exitCode = await new Promise<number | null>((resolve) => {
      child.once("exit", (code) => resolve(code));
    });
    assert.equal(exitCode, 0);

    assert.equal(localReceived.length, countBefore + 1);
    const deliveredReq = localReceived[localReceived.length - 1]!;
    assert.equal(deliveredReq.rawBody, rawBody);
    assert.equal(deliveredReq.headers["stripe-signature"], sig.headerValue);
    assert.equal(deliveredReq.headers["x-hookledger-event-id"], event.id);
  });
});
