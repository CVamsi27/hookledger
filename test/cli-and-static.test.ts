import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { promisify } from "node:util";
import { startServer } from "../src/server/index.ts";
import type {
  DriftAuditRecord,
  EndpointPublicView,
  WebhookEventRecord,
} from "../src/shared/types.ts";

const execFileAsync = promisify(execFile);

async function loginCookieOverHttp(baseUrl: string, email: string): Promise<string> {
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
  return setCookie.split(";")[0];
}

describe("CLI, static middleware, filtering, test-event, inline drift audit, and delete", () => {
  let tmpDir: string;
  let staticDir: string;
  let serverInstance: Awaited<ReturnType<typeof startServer>>;
  let downstreamServer: ReturnType<typeof createServer>;
  let downstreamUrl: string;
  let sessionCookie: string;
  let apiKey: string;

  before(async () => {
    tmpDir = mkdtempSync(path.join(os.tmpdir(), "hookledger-cli-test-"));
    staticDir = path.join(tmpDir, "client-dist");
    mkdirSync(path.join(staticDir, "assets"), { recursive: true });
    writeFileSync(
      path.join(staticDir, "index.html"),
      "<!doctype html><html><body><div id='root'>HookLedger</div></body></html>",
      "utf8",
    );
    writeFileSync(path.join(staticDir, "assets", "app.js"), "console.log('ok');", "utf8");

    downstreamServer = createServer((_req, res) => {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ received: true }));
    });
    await new Promise<void>((resolve) => {
      downstreamServer.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = downstreamServer.address() as AddressInfo;
    downstreamUrl = `http://127.0.0.1:${addr.port}/hook`;

    serverInstance = await startServer({
      port: 0,
      hostname: "127.0.0.1",
      dbPath: path.join(tmpDir, "cli-test.db"),
      staticDir,
    });

    sessionCookie = await loginCookieOverHttp(serverInstance.baseUrl, "cli-owner@acme.io");
    const keyRes = await fetch(`${serverInstance.baseUrl}/api/api-keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: sessionCookie,
      },
      body: JSON.stringify({ name: "CLI Test Key", role: "owner" }),
    });
    assert.equal(keyRes.status, 201);
    const keyJson = (await keyRes.json()) as { plaintextKey: string };
    apiKey = keyJson.plaintextKey;
    assert.ok(apiKey.startsWith("hl_key_"));
  });

  after(async () => {
    await serverInstance.close();
    await new Promise<void>((resolve, reject) => {
      downstreamServer.close((err) => (err ? reject(err) : resolve()));
    });
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("serves static assets and SPA fallback while blocking traversal", async () => {
    const healthRes = await fetch(`${serverInstance.baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as { ok: boolean };
    assert.equal(health.ok, true);

    const rootRes = await fetch(`${serverInstance.baseUrl}/`);
    assert.equal(rootRes.status, 200);
    assert.match(await rootRes.text(), /HookLedger/);

    const spaRes = await fetch(`${serverInstance.baseUrl}/drift`);
    assert.equal(spaRes.status, 200);
    assert.match(await spaRes.text(), /HookLedger/);

    const jsRes = await fetch(`${serverInstance.baseUrl}/assets/app.js`);
    assert.equal(jsRes.status, 200);
    assert.match(jsRes.headers.get("content-type") ?? "", /javascript/);

    const missingAssetRes = await fetch(`${serverInstance.baseUrl}/assets/missing.js`);
    assert.equal(missingAssetRes.status, 404);

    const traversalRes = await fetch(
      `${serverInstance.baseUrl}/assets/..%2f..%2fcli-test.db`,
    );
    assert.equal(traversalRes.status, 403);
  });

  it("supports test-event, filtering, inline appSnapshot drift audit, CLI replay/drift with --api-key & HOOKLEDGER_API_KEY, and delete", async () => {
    const createRes = await fetch(`${serverInstance.baseUrl}/api/endpoints`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        name: "CLI Razorpay Endpoint",
        provider: "razorpay",
        targetUrl: downstreamUrl,
      }),
    });
    assert.equal(createRes.status, 201);
    const { endpoint } = (await createRes.json()) as { endpoint: EndpointPublicView };

    const testEventRes = await fetch(
      `${serverInstance.baseUrl}/api/endpoints/${endpoint.id}/test-event`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          customerId: "cus_rzp_cli",
          customerEmail: "cli@razorpay.test",
          planId: "scale_annual",
        }),
      },
    );
    assert.equal(testEventRes.status, 202);
    const { event } = (await testEventRes.json()) as { event: WebhookEventRecord };
    assert.equal(event.deliveryStatus, "queued");

    await serverInstance.worker.drainDueJobs();

    const filteredRes = await fetch(
      `${serverInstance.baseUrl}/api/events?endpointId=${endpoint.id}&provider=razorpay&status=delivered&q=cli@razorpay.test`,
      { headers: { Authorization: `Bearer ${apiKey}` } },
    );
    assert.equal(filteredRes.status, 200);
    const filteredData = (await filteredRes.json()) as { events: WebhookEventRecord[] };
    assert.equal(filteredData.events.length, 1);
    assert.equal(filteredData.events[0].id, event.id);

    const inlineAuditRes = await fetch(
      `${serverInstance.baseUrl}/api/endpoints/${endpoint.id}/drift-audit`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          appSnapshot: [
            {
              customerId: "cus_rzp_cli",
              planId: "starter_monthly",
              status: "active",
            },
          ],
        }),
      },
    );
    assert.equal(inlineAuditRes.status, 200);
    const { audit } = (await inlineAuditRes.json()) as { audit: DriftAuditRecord };
    assert.equal(audit.planMismatchCount, 1);

    // Unauthenticated CLI replay fails with 401
    await assert.rejects(
      execFileAsync(
        process.execPath,
        [
          "src/cli.ts",
          "replay",
          event.id,
          "--to",
          downstreamUrl,
          "--server",
          serverInstance.baseUrl,
        ],
        {
          cwd: path.resolve(import.meta.dirname, ".."),
          env: { ...process.env, HOOKLEDGER_API_KEY: "" },
        },
      ),
    );

    // Run CLI replay against live ephemeral server with --api-key
    const cliReplay = await execFileAsync(
      process.execPath,
      [
        "src/cli.ts",
        "replay",
        event.id,
        "--to",
        downstreamUrl,
        "--server",
        serverInstance.baseUrl,
        "--api-key",
        apiKey,
        "--json",
      ],
      { cwd: path.resolve(import.meta.dirname, "..") },
    );
    const replayParsed = JSON.parse(cliReplay.stdout) as { ok: boolean; attempt: { httpStatus: number } };
    assert.equal(replayParsed.ok, true);
    assert.equal(replayParsed.attempt.httpStatus, 200);

    // Seed demo incident via API and verify CLI drift command via HOOKLEDGER_API_KEY env var
    const demoSeed = await fetch(`${serverInstance.baseUrl}/api/demo/seed`, {
      method: "POST",
      headers: { Cookie: sessionCookie },
    });
    assert.equal(demoSeed.status, 201);
    const seeded = (await demoSeed.json()) as { endpoint: EndpointPublicView };

    const cliDrift = await execFileAsync(
      process.execPath,
      ["src/cli.ts", "drift", seeded.endpoint.id, "--server", serverInstance.baseUrl, "--json"],
      {
        cwd: path.resolve(import.meta.dirname, ".."),
        env: { ...process.env, HOOKLEDGER_API_KEY: apiKey },
      },
    );
    const driftParsed = JSON.parse(cliDrift.stdout) as { audit: DriftAuditRecord };
    assert.equal(driftParsed.audit.churnRiskCount, 1);
    assert.equal(driftParsed.audit.revenueLeakCount, 1);

    // CLI exits non-zero on API error (missing event)
    await assert.rejects(
      execFileAsync(
        process.execPath,
        [
          "src/cli.ts",
          "replay",
          "evt_does_not_exist",
          "--server",
          serverInstance.baseUrl,
          "--api-key",
          apiKey,
        ],
        { cwd: path.resolve(import.meta.dirname, "..") },
      ),
    );

    // Delete endpoint cascades cleanly
    const delRes = await fetch(`${serverInstance.baseUrl}/api/endpoints/${endpoint.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    assert.equal(delRes.status, 200);
  });
});
