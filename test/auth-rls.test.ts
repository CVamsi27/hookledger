import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { createApp } from "../src/server/app.ts";
import { createApiKeyRecord } from "../src/server/auth.ts";
import { createDatabase, LOCAL_OSS_WORKSPACE_ID } from "../src/server/db.ts";
import { buildProviderPayload, signPayload } from "../src/server/providers.ts";
import type {
  ApiKeyPublicView,
  AuditLogRecord,
  AuthMeResponse,
  EndpointPublicView,
  WebhookEventRecord,
} from "../src/shared/types.ts";

function extractSessionCookie(response: Response): string {
  const setCookie = response.headers.get("set-cookie");
  assert.ok(setCookie, "Expected Set-Cookie header");
  const cookiePair = setCookie.split(";")[0];
  assert.match(cookiePair, /^hookledger_session=.+/);
  return cookiePair;
}

async function signInViaMagicLink(
  app: ReturnType<typeof createApp>,
  email: string,
): Promise<{
  cookie: string;
  userId: string;
  workspaceId: string;
}> {
  const reqRes = await app.request("http://localhost/api/auth/request-link", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  assert.equal(reqRes.status, 200);
  const reqJson = (await reqRes.json()) as {
    ok: boolean;
    devToken?: string;
  };
  assert.equal(reqJson.ok, true);
  assert.ok(reqJson.devToken, "Expected devToken in non-production");

  const verifyRes = await app.request("http://localhost/api/auth/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: reqJson.devToken }),
  });
  assert.equal(verifyRes.status, 200);
  const cookie = extractSessionCookie(verifyRes);
  const verifyJson = (await verifyRes.json()) as {
    user: { id: string };
    workspace: { id: string };
  };

  return {
    cookie,
    userId: verifyJson.user.id,
    workspaceId: verifyJson.workspace.id,
  };
}

describe("Phase 2 Auth, RBAC, CSRF, Multi-Tenant Isolation & RLS Migration", () => {
  it("supports magic-link login, single-use token enforcement, session cookie verification, logout, and hides devToken in production", async () => {
    const db = createDatabase(":memory:");
    const app = createApp({ db, authMode: "required" });

    try {
      // Unauthenticated /api/auth/me and /api/endpoints return 401
      const unauthMe = await app.request("http://localhost/api/auth/me");
      assert.equal(unauthMe.status, 401);
      const unauthEp = await app.request("http://localhost/api/endpoints");
      assert.equal(unauthEp.status, 401);

      // Request magic link in dev mode returns devToken
      const reqRes = await app.request("http://localhost/api/auth/request-link", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "alice@acme.io" }),
      });
      assert.equal(reqRes.status, 200);
      const reqJson = (await reqRes.json()) as { ok: boolean; devToken?: string };
      assert.equal(reqJson.ok, true);
      assert.ok(reqJson.devToken);

      // Verify sets HttpOnly; SameSite=Lax; Path=/ cookie
      const verifyRes = await app.request("http://localhost/api/auth/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: reqJson.devToken }),
      });
      assert.equal(verifyRes.status, 200);
      const setCookie = verifyRes.headers.get("set-cookie") ?? "";
      assert.match(setCookie, /HttpOnly/i);
      assert.match(setCookie, /SameSite=Lax/i);
      assert.match(setCookie, /Path=\//i);
      const cookie = extractSessionCookie(verifyRes);

      // Re-using consumed magic link fails with 401
      const replayVerify = await app.request("http://localhost/api/auth/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: reqJson.devToken }),
      });
      assert.equal(replayVerify.status, 401);

      // Tampered session cookie is rejected
      const tamperedRes = await app.request("http://localhost/api/auth/me", {
        headers: { Cookie: `${cookie}ff` },
      });
      assert.equal(tamperedRes.status, 401);

      // Valid session cookie authenticates /api/auth/me
      const meRes = await app.request("http://localhost/api/auth/me", {
        headers: { Cookie: cookie },
      });
      assert.equal(meRes.status, 200);
      const meJson = (await meRes.json()) as AuthMeResponse;
      assert.equal(meJson.authenticated, true);
      assert.equal(meJson.authMethod, "session");
      assert.equal(meJson.user?.email, "alice@acme.io");
      assert.equal(meJson.workspace?.role, "owner");

      // Logout revokes the session immediately
      const logoutRes = await app.request("http://localhost/api/auth/logout", {
        method: "POST",
        headers: { Cookie: cookie, Origin: "http://localhost" },
      });
      assert.equal(logoutRes.status, 200);

      const postLogoutMe = await app.request("http://localhost/api/auth/me", {
        headers: { Cookie: cookie },
      });
      assert.equal(postLogoutMe.status, 401);

      // GET /api/auth/verify?token=... supports browser HTML redirect (302) and JSON fetch
      const getLinkRes = await app.request("http://localhost/api/auth/request-link", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "alice@acme.io" }),
      });
      const getLinkJson = (await getLinkRes.json()) as { devToken: string };
      const browserVerifyRes = await app.request(
        `http://localhost/api/auth/verify?token=${encodeURIComponent(getLinkJson.devToken)}`,
        {
          method: "GET",
          headers: { Accept: "text/html,application/xhtml+xml" },
        },
      );
      assert.equal(browserVerifyRes.status, 302);
      assert.equal(browserVerifyRes.headers.get("location"), "/");
      const browserCookie = extractSessionCookie(browserVerifyRes);
      const browserMeRes = await app.request("http://localhost/api/auth/me", {
        headers: { Cookie: browserCookie },
      });
      assert.equal(browserMeRes.status, 200);

      // NODE_ENV=production hides devToken
      const prevNodeEnv = process.env.NODE_ENV;
      const prevMasterKey = process.env.HOOKLEDGER_MASTER_KEY_V1;
      try {
        process.env.NODE_ENV = "production";
        process.env.HOOKLEDGER_MASTER_KEY_V1 = "a".repeat(64);
        const prodApp = createApp({ db, authMode: "required" });
        const prodLinkRes = await prodApp.request("http://localhost/api/auth/request-link", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: "prod@acme.io" }),
        });
        assert.equal(prodLinkRes.status, 200);
        const prodLinkJson = (await prodLinkRes.json()) as { devToken?: string };
        assert.equal(prodLinkJson.devToken, undefined);
      } finally {
        if (prevNodeEnv === undefined) {
          delete process.env.NODE_ENV;
        } else {
          process.env.NODE_ENV = prevNodeEnv;
        }
        if (prevMasterKey === undefined) {
          delete process.env.HOOKLEDGER_MASTER_KEY_V1;
        } else {
          process.env.HOOKLEDGER_MASTER_KEY_V1 = prevMasterKey;
        }
      }
    } finally {
      db.close();
    }
  });

  it("enforces CSRF Origin host check on cookie-authenticated mutations while allowing same-host Origin and Bearer API keys", async () => {
    const db = createDatabase(":memory:");
    const app = createApp({ db, authMode: "required" });

    try {
      const alice = await signInViaMagicLink(app, "alice@csrf.test");

      // Cross-origin cookie mutation is blocked with 403
      const evilOriginRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: alice.cookie,
          Origin: "https://evil.attacker.invalid",
        },
        body: JSON.stringify({
          name: "CSRF Target",
          provider: "stripe",
          targetUrl: "https://example.com/hook",
        }),
      });
      assert.equal(evilOriginRes.status, 403);

      // Null Origin cookie mutation is blocked with 403
      const nullOriginRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: alice.cookie,
          Origin: "null",
        },
        body: JSON.stringify({
          name: "CSRF Null Origin",
          provider: "stripe",
          targetUrl: "https://example.com/hook",
        }),
      });
      assert.equal(nullOriginRes.status, 403);

      // Matching Origin passes
      const okOriginRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: alice.cookie,
          Origin: "http://localhost",
        },
        body: JSON.stringify({
          name: "Legit Origin",
          provider: "stripe",
          targetUrl: "https://example.com/hook",
        }),
      });
      assert.equal(okOriginRes.status, 201);

      // Bearer API key is not subject to cookie CSRF check
      const { plaintextKey } = createApiKeyRecord(db, {
        workspaceId: alice.workspaceId,
        name: "CLI Key",
        role: "owner",
      });
      const bearerRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${plaintextKey}`,
          Origin: "https://some-script.example.com",
        },
        body: JSON.stringify({
          name: "Bearer Created",
          provider: "generic",
          targetUrl: "https://example.com/hook",
        }),
      });
      assert.equal(bearerRes.status, 201);
    } finally {
      db.close();
    }
  });

  it("isolates endpoints, events, drift audits, and API keys strictly across workspaces (404 cross-tenant)", async () => {
    const db = createDatabase(":memory:");
    const app = createApp({ db, authMode: "required" });

    try {
      const tenantA = await signInViaMagicLink(app, "owner-a@alpha.io");
      const tenantB = await signInViaMagicLink(app, "owner-b@beta.io");
      assert.notEqual(tenantA.workspaceId, tenantB.workspaceId);

      // Tenant A creates an endpoint and ingests a signed event
      const epARes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: tenantA.cookie },
        body: JSON.stringify({
          name: "Alpha Stripe",
          provider: "stripe",
          targetUrl: "https://example.com/alpha-hook",
        }),
      });
      assert.equal(epARes.status, 201);
      const { endpoint: epA, plaintextSigningSecret } = (await epARes.json()) as {
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
      };
      assert.equal(epA.workspaceId, tenantA.workspaceId);

      const rawBody = JSON.stringify(
        buildProviderPayload("stripe", {
          providerEventId: "evt_alpha_1",
          customerId: "cus_alpha_1",
        }),
      );
      const signed = signPayload("stripe", rawBody, plaintextSigningSecret);
      const ingRes = await app.request(`http://localhost/ingest/${epA.ingestKey}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [signed.headerName]: signed.headerValue,
        },
        body: rawBody,
      });
      assert.equal(ingRes.status, 202);
      const { event: evtA } = (await ingRes.json()) as { event: WebhookEventRecord };

      // Tenant A creates an API key
      const keyARes = await app.request("http://localhost/api/api-keys", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: tenantA.cookie },
        body: JSON.stringify({ name: "Alpha Key", role: "member" }),
      });
      assert.equal(keyARes.status, 201);
      const { apiKey: keyA } = (await keyARes.json()) as { apiKey: ApiKeyPublicView };

      // Tenant B cannot see Tenant A's endpoints, events, or API keys
      const listEpB = await app.request("http://localhost/api/endpoints", {
        headers: { Cookie: tenantB.cookie },
      });
      assert.equal(listEpB.status, 200);
      assert.equal(((await listEpB.json()) as { endpoints: unknown[] }).endpoints.length, 0);

      const listEvtB = await app.request(
        `http://localhost/api/events?endpointId=${encodeURIComponent(epA.id)}`,
        { headers: { Cookie: tenantB.cookie } },
      );
      assert.equal(listEvtB.status, 200);
      assert.equal(((await listEvtB.json()) as { events: unknown[] }).events.length, 0);

      const listKeysB = await app.request("http://localhost/api/api-keys", {
        headers: { Cookie: tenantB.cookie },
      });
      assert.equal(listKeysB.status, 200);
      assert.equal(((await listKeysB.json()) as { apiKeys: unknown[] }).apiKeys.length, 0);

      // Cross-tenant resource lookups/mutations all return 404
      const crossTenantChecks: Array<{ method: string; url: string; body?: unknown }> = [
        { method: "GET", url: `http://localhost/api/events/${evtA.id}` },
        { method: "POST", url: `http://localhost/api/events/${evtA.id}/replay`, body: {} },
        { method: "PATCH", url: `http://localhost/api/endpoints/${epA.id}`, body: { name: "Hijack" } },
        { method: "DELETE", url: `http://localhost/api/endpoints/${epA.id}` },
        { method: "POST", url: `http://localhost/api/endpoints/${epA.id}/reveal-secret` },
        { method: "POST", url: `http://localhost/api/endpoints/${epA.id}/rotate-secret`, body: {} },
        { method: "POST", url: `http://localhost/api/endpoints/${epA.id}/test-event`, body: {} },
        {
          method: "POST",
          url: `http://localhost/api/endpoints/${epA.id}/drift-audit`,
          body: { appSnapshot: [] },
        },
        {
          method: "POST",
          url: `http://localhost/api/endpoints/${epA.id}/provider-sync`,
          body: { providerSnapshot: [], appSnapshot: [] },
        },
        { method: "GET", url: `http://localhost/api/endpoints/${epA.id}/drift-audits` },
        { method: "DELETE", url: `http://localhost/api/api-keys/${keyA.id}` },
      ];

      for (const check of crossTenantChecks) {
        const res = await app.request(check.url, {
          method: check.method,
          headers: {
            "Content-Type": "application/json",
            Cookie: tenantB.cookie,
          },
          body: check.body ? JSON.stringify(check.body) : undefined,
        });
        assert.equal(
          res.status,
          404,
          `Expected 404 for cross-tenant ${check.method} ${check.url}, got ${res.status}`,
        );
      }

      // Tenant A's endpoint is untouched
      const listEpA = await app.request("http://localhost/api/endpoints", {
        headers: { Cookie: tenantA.cookie },
      });
      const epListA = (await listEpA.json()) as { endpoints: EndpointPublicView[] };
      assert.equal(epListA.endpoints.length, 1);
      assert.equal(epListA.endpoints[0].name, "Alpha Stripe");
    } finally {
      db.close();
    }
  });

  it("enforces RBAC role hierarchy (readonly < member < owner) and API key revocation + audit logs", async () => {
    const db = createDatabase(":memory:");
    const app = createApp({ db, authMode: "required" });

    try {
      const ownerSession = await signInViaMagicLink(app, "rbac-owner@acme.io");

      // Owner creates readonly, member, and owner API keys
      const roRes = await app.request("http://localhost/api/api-keys", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerSession.cookie },
        body: JSON.stringify({ name: "ReadOnly Key", role: "readonly" }),
      });
      assert.equal(roRes.status, 201);
      const roKey = (await roRes.json()) as { apiKey: ApiKeyPublicView; plaintextKey: string };
      assert.ok(roKey.plaintextKey.startsWith("hl_key_"));

      const memRes = await app.request("http://localhost/api/api-keys", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerSession.cookie },
        body: JSON.stringify({ name: "Member Key", role: "member" }),
      });
      assert.equal(memRes.status, 201);
      const memKey = (await memRes.json()) as { apiKey: ApiKeyPublicView; plaintextKey: string };

      const ownKeyRes = await app.request("http://localhost/api/api-keys", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerSession.cookie },
        body: JSON.stringify({ name: "Owner Key", role: "owner" }),
      });
      assert.equal(ownKeyRes.status, 201);
      const ownKey = (await ownKeyRes.json()) as { apiKey: ApiKeyPublicView; plaintextKey: string };

      // Member creates endpoint
      const createEpRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${memKey.plaintextKey}`,
        },
        body: JSON.stringify({
          name: "RBAC Endpoint",
          provider: "stripe",
          targetUrl: "https://example.com/hook",
        }),
      });
      assert.equal(createEpRes.status, 201);
      const { endpoint } = (await createEpRes.json()) as { endpoint: EndpointPublicView };

      // Readonly can GET endpoints, events, drift-audits, and /api/auth/me
      assert.equal(
        (
          await app.request("http://localhost/api/endpoints", {
            headers: { Authorization: `Bearer ${roKey.plaintextKey}` },
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await app.request("http://localhost/api/events", {
            headers: { Authorization: `Bearer ${roKey.plaintextKey}` },
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await app.request(`http://localhost/api/endpoints/${endpoint.id}/drift-audits`, {
            headers: { Authorization: `Bearer ${roKey.plaintextKey}` },
          })
        ).status,
        200,
      );

      // Readonly is forbidden (403) from member and owner mutations
      assert.equal(
        (
          await app.request("http://localhost/api/endpoints", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${roKey.plaintextKey}`,
            },
            body: JSON.stringify({
              name: "Nope",
              provider: "stripe",
              targetUrl: "https://example.com/hook",
            }),
          })
        ).status,
        403,
      );
      assert.equal(
        (
          await app.request(`http://localhost/api/endpoints/${endpoint.id}`, {
            method: "PATCH",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${roKey.plaintextKey}`,
            },
            body: JSON.stringify({ name: "Nope" }),
          })
        ).status,
        403,
      );
      assert.equal(
        (
          await app.request(`http://localhost/api/endpoints/${endpoint.id}/reveal-secret`, {
            method: "POST",
            headers: { Authorization: `Bearer ${roKey.plaintextKey}` },
          })
        ).status,
        403,
      );

      // Member can PATCH and run drift-audit, but is forbidden (403) from owner actions
      assert.equal(
        (
          await app.request(`http://localhost/api/endpoints/${endpoint.id}`, {
            method: "PATCH",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${memKey.plaintextKey}`,
            },
            body: JSON.stringify({ name: "RBAC Updated" }),
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await app.request(`http://localhost/api/endpoints/${endpoint.id}/drift-audit`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${memKey.plaintextKey}`,
            },
            body: JSON.stringify({ appSnapshot: [] }),
          })
        ).status,
        200,
      );

      for (const ownerAction of [
        { method: "POST", url: `http://localhost/api/endpoints/${endpoint.id}/reveal-secret` },
        { method: "POST", url: `http://localhost/api/endpoints/${endpoint.id}/rotate-secret` },
        { method: "DELETE", url: `http://localhost/api/endpoints/${endpoint.id}` },
        { method: "GET", url: "http://localhost/api/api-keys" },
        { method: "POST", url: "http://localhost/api/api-keys" },
      ]) {
        const res = await app.request(ownerAction.url, {
          method: ownerAction.method,
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${memKey.plaintextKey}`,
          },
          body: ownerAction.method === "POST" ? JSON.stringify({}) : undefined,
        });
        assert.equal(
          res.status,
          403,
          `Expected 403 for member on ${ownerAction.method} ${ownerAction.url}, got ${res.status}`,
        );
      }

      // Owner API key can reveal-secret (writes audit_logs) and revoke member key
      const revealRes = await app.request(
        `http://localhost/api/endpoints/${endpoint.id}/reveal-secret`,
        {
          method: "POST",
          headers: { Authorization: `Bearer ${ownKey.plaintextKey}` },
        },
      );
      assert.equal(revealRes.status, 200);

      const revokeRes = await app.request(
        `http://localhost/api/api-keys/${memKey.apiKey.id}`,
        {
          method: "DELETE",
          headers: { Authorization: `Bearer ${ownKey.plaintextKey}` },
        },
      );
      assert.equal(revokeRes.status, 200);

      // Revoked key fails with 401
      const afterRevoke = await app.request("http://localhost/api/endpoints", {
        headers: { Authorization: `Bearer ${memKey.plaintextKey}` },
      });
      assert.equal(afterRevoke.status, 401);

      // Audit logs captured reveal_secret and api_key.revoked
      const logsRes = await app.request("http://localhost/api/audit-logs", {
        headers: { Authorization: `Bearer ${ownKey.plaintextKey}` },
      });
      assert.equal(logsRes.status, 200);
      const logsJson = (await logsRes.json()) as { auditLogs: AuditLogRecord[] };
      const actions = logsJson.auditLogs.map((l) => l.action);
      assert.ok(actions.includes("endpoint.reveal_secret"));
      assert.ok(actions.includes("api_key.revoked"));
    } finally {
      db.close();
    }
  });

  it("supports HOOKLEDGER_AUTH_MODE=none resolving deterministic ws_local_default as owner", async () => {
    const db = createDatabase(":memory:");
    const prevAuthMode = process.env.HOOKLEDGER_AUTH_MODE;
    process.env.HOOKLEDGER_AUTH_MODE = "none";

    try {
      const app = createApp({ db });
      const meRes = await app.request("http://localhost/api/auth/me");
      assert.equal(meRes.status, 200);
      const meJson = (await meRes.json()) as AuthMeResponse;
      assert.equal(meJson.authenticated, true);
      assert.equal(meJson.authMode, "none");
      assert.equal(meJson.authMethod, "local_oss");
      assert.equal(meJson.workspace?.id, LOCAL_OSS_WORKSPACE_ID);
      assert.equal(meJson.workspace?.role, "owner");

      const epRes = await app.request("http://localhost/api/endpoints", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "OSS Local Endpoint",
          provider: "stripe",
          targetUrl: "https://example.com/hook",
        }),
      });
      assert.equal(epRes.status, 201);
      const { endpoint } = (await epRes.json()) as { endpoint: EndpointPublicView };
      assert.equal(endpoint.workspaceId, LOCAL_OSS_WORKSPACE_ID);

      // Owner operations work without credentials in HOOKLEDGER_AUTH_MODE=none
      const revealRes = await app.request(
        `http://localhost/api/endpoints/${endpoint.id}/reveal-secret`,
        { method: "POST" },
      );
      assert.equal(revealRes.status, 200);
    } finally {
      if (prevAuthMode === undefined) {
        delete process.env.HOOKLEDGER_AUTH_MODE;
      } else {
        process.env.HOOKLEDGER_AUTH_MODE = prevAuthMode;
      }
      db.close();
    }
  });

  it("ships valid Phase 2 PostgreSQL migration DDL with RLS policies", () => {
    const sqlPath = path.resolve(
      import.meta.dirname,
      "../migrations/002_phase2_auth_and_monotonic.sql",
    );
    const sql = readFileSync(sqlPath, "utf8");

    for (const expectedTable of [
      "users",
      "workspaces",
      "workspace_members",
      "auth_sessions",
      "auth_magic_links",
      "api_keys",
      "audit_logs",
    ]) {
      assert.match(sql, new RegExp(`CREATE TABLE IF NOT EXISTS ${expectedTable}\\b`));
    }

    assert.match(sql, /provider_api_key_enc/);
    assert.match(sql, /provider_api_key_last4/);
    assert.match(sql, /source_mode/);
    assert.match(sql, /ENABLE ROW LEVEL SECURITY/);
    assert.match(sql, /FORCE ROW LEVEL SECURITY/);
    assert.match(sql, /current_setting\('app\.current_workspace_id',\s*true\)/);
  });
});
