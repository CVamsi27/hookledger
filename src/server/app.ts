import { randomBytes, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Hono } from "hono";
import {
  getEndpointById,
  getEndpointByIngestKey,
  getEventAttempts,
  getEventById,
  listDriftAudits,
  listEndpoints,
  mapEventRow,
} from "./db.ts";
import type { WebhookEventSqlRow } from "./db.ts";
import { createDemoState, mountDemoRoutes, seedDemoIncident } from "./demo.ts";
import type { DemoState } from "./demo.ts";
import { forwardEvent } from "./forwarder.ts";
import {
  buildProviderPayload,
  normalizeBillingEvent,
  signPayload,
  verifySignature,
} from "./providers.ts";
import { runDriftAudit } from "./reconciler.ts";
import { createStaticMiddleware } from "./static.ts";
import {
  PROVIDERS,
  type AppEntitlementRecord,
  type DeliveryStatus,
  type Provider,
} from "../shared/types.ts";

export interface CreateAppOptions {
  db: DatabaseSync;
  demoState?: DemoState;
  getBaseUrl?: () => string;
  fetcher?: typeof fetch;
  staticDir?: string;
}

function isValidProvider(value: unknown): value is Provider {
  return typeof value === "string" && (PROVIDERS as readonly string[]).includes(value);
}

function parseHttpUrl(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

async function readOptionalJsonBody(c: {
  req: { text: () => Promise<string> };
}): Promise<Record<string, unknown> | null> {
  const raw = await c.req.text();
  if (!raw.trim()) {
    return {};
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function normalizeSnapshotArray(rawPayload: unknown): AppEntitlementRecord[] | null {
  let candidateList: unknown = rawPayload;
  if (rawPayload && typeof rawPayload === "object" && !Array.isArray(rawPayload)) {
    const obj = rawPayload as Record<string, unknown>;
    candidateList = obj.entitlements ?? obj.items ?? obj.records ?? obj.appSnapshot;
  }

  if (!Array.isArray(candidateList)) {
    return null;
  }

  const normalized: AppEntitlementRecord[] = [];
  for (const item of candidateList) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      continue;
    }
    const rec = item as Record<string, unknown>;
    const customerId =
      typeof rec.customerId === "string"
        ? rec.customerId.trim()
        : typeof rec.customer_id === "string"
          ? rec.customer_id.trim()
          : "";
    if (!customerId) {
      continue;
    }
    const customerEmail =
      typeof rec.customerEmail === "string"
        ? rec.customerEmail
        : typeof rec.customer_email === "string"
          ? rec.customer_email
          : null;
    const planId =
      typeof rec.planId === "string"
        ? rec.planId
        : typeof rec.plan_id === "string"
          ? rec.plan_id
          : null;
    const status =
      typeof rec.status === "string" && rec.status.trim().length > 0
        ? rec.status.trim()
        : "unknown";

    normalized.push({
      customerId,
      customerEmail,
      planId,
      status,
    });
  }

  return normalized;
}

export function createApp(options: CreateAppOptions): Hono {
  const { db } = options;
  const demoState = options.demoState ?? createDemoState();
  const fetcher = options.fetcher ?? fetch;
  const app = new Hono();

  function resolveBaseUrl(requestUrl: string): string {
    if (options.getBaseUrl) {
      return options.getBaseUrl().replace(/\/+$/, "");
    }
    return new URL(requestUrl).origin;
  }

  app.get("/api/health", (c) => {
    return c.json({
      ok: true,
      service: "hookledger",
      timestamp: new Date().toISOString(),
    });
  });

  app.post("/ingest/:ingestKey", async (c) => {
    const ingestKey = c.req.param("ingestKey");
    const endpoint = getEndpointByIngestKey(db, ingestKey);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    // Read raw UTF-8 text before JSON parsing so HMAC checks verify exact bytes.
    const rawBody = await c.req.text();
    const rawHeaders = c.req.header();
    const headers: Record<string, string> = {};
    for (const [key, value] of Object.entries(rawHeaders)) {
      headers[key.toLowerCase()] = value;
    }

    const sigResult = verifySignature(
      endpoint.provider,
      rawBody,
      headers,
      endpoint.signingSecret,
    );

    let parsedBody: unknown = null;
    let jsonParseFailed = false;
    try {
      parsedBody = rawBody.length > 0 ? JSON.parse(rawBody) : {};
    } catch {
      jsonParseFailed = true;
    }

    if (sigResult.valid && jsonParseFailed) {
      return c.json({ error: "Invalid JSON payload" }, 400);
    }

    const normalized = jsonParseFailed
      ? {
          providerEventId: null,
          eventType: "invalid_json",
          customerEmail: null,
          customerId: null,
          subscriptionId: null,
          planId: null,
          billingStatus: null,
          amountCents: null,
          currency: null,
        }
      : normalizeBillingEvent(endpoint.provider, parsedBody);

    let isDuplicate = false;
    let duplicateOfEventId: string | null = null;
    if (sigResult.valid && normalized.providerEventId) {
      const existing = db
        .prepare(
          `SELECT id FROM webhook_events
           WHERE endpoint_id = ?
             AND provider_event_id = ?
             AND signature_valid = 1
             AND is_duplicate = 0
           LIMIT 1`,
        )
        .get(endpoint.id, normalized.providerEventId) as { id: string } | undefined;

      if (existing) {
        isDuplicate = true;
        duplicateOfEventId = existing.id;
      }
    }

    const eventId = `evt_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const createdAt = new Date().toISOString();
    const initialStatus: DeliveryStatus = !sigResult.valid
      ? "rejected_signature"
      : isDuplicate
        ? "duplicate"
        : "pending";

    db.prepare(
      `INSERT INTO webhook_events (
        id, endpoint_id, provider, provider_event_id, event_type,
        signature_valid, is_duplicate, customer_email, customer_id,
        subscription_id, plan_id, billing_status, amount_cents, currency,
        headers_json, raw_body, delivery_status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      eventId,
      endpoint.id,
      endpoint.provider,
      normalized.providerEventId,
      normalized.eventType,
      sigResult.valid ? 1 : 0,
      isDuplicate ? 1 : 0,
      normalized.customerEmail,
      normalized.customerId,
      normalized.subscriptionId,
      normalized.planId,
      normalized.billingStatus,
      normalized.amountCents,
      normalized.currency,
      JSON.stringify(headers),
      rawBody,
      initialStatus,
      createdAt,
    );

    const insertedEvent = getEventById(db, eventId);
    if (!insertedEvent) {
      return c.json({ error: "Failed to persist webhook event" }, 500);
    }

    if (!sigResult.valid) {
      return c.json(
        {
          ok: false,
          rejected: true,
          reason: sigResult.reason ?? "Signature verification failed",
          event: insertedEvent,
        },
        401,
      );
    }

    if (isDuplicate) {
      return c.json({
        ok: true,
        duplicate: true,
        duplicateOfEventId,
        event: insertedEvent,
      });
    }

    const forwardResult = await forwardEvent(db, insertedEvent, {
      targetUrl: endpoint.targetUrl,
      triggerSource: "initial",
      fetcher,
    });

    return c.json({
      ok: true,
      duplicate: false,
      event: forwardResult.event,
      attempt: forwardResult.attempt,
    });
  });

  app.get("/api/endpoints", (c) => {
    return c.json({
      endpoints: listEndpoints(db),
    });
  });

  app.post("/api/endpoints", async (c) => {
    const body = await readOptionalJsonBody(c);
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    const name = typeof body.name === "string" ? body.name.trim() : "";
    if (!name) {
      return c.json({ error: "Endpoint name is required" }, 400);
    }

    if (!isValidProvider(body.provider)) {
      return c.json(
        { error: `Provider must be one of: ${PROVIDERS.join(", ")}` },
        400,
      );
    }

    const rawTargetUrl = body.targetUrl ?? body.target_url;
    const targetUrl = parseHttpUrl(rawTargetUrl);
    if (!targetUrl) {
      return c.json({ error: "targetUrl must be a valid http:// or https:// URL" }, 400);
    }

    const rawSnapshotUrl = body.snapshotUrl ?? body.snapshot_url;
    let snapshotUrl: string | null = null;
    if (typeof rawSnapshotUrl === "string" && rawSnapshotUrl.trim().length > 0) {
      snapshotUrl = parseHttpUrl(rawSnapshotUrl);
      if (!snapshotUrl) {
        return c.json(
          { error: "snapshotUrl must be a valid http:// or https:// URL" },
          400,
        );
      }
    }

    const rawSnapshotToken = body.snapshotAuthToken ?? body.snapshot_auth_token;
    const snapshotAuthToken =
      typeof rawSnapshotToken === "string" && rawSnapshotToken.trim().length > 0
        ? rawSnapshotToken.trim()
        : null;

    const rawSecret = body.signingSecret ?? body.signing_secret;
    const signingSecret =
      typeof rawSecret === "string" && rawSecret.trim().length > 0
        ? rawSecret.trim()
        : `whsec_${randomBytes(18).toString("hex")}`;

    const endpointId = `ep_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
    const ingestKey = `ing_${randomBytes(12).toString("hex")}`;
    const createdAt = new Date().toISOString();

    db.prepare(
      `INSERT INTO endpoints (
        id, name, provider, ingest_key, signing_secret, target_url, snapshot_url, snapshot_auth_token, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      endpointId,
      name,
      body.provider,
      ingestKey,
      signingSecret,
      targetUrl,
      snapshotUrl,
      snapshotAuthToken,
      createdAt,
    );

    const endpoint = getEndpointById(db, endpointId);
    return c.json({ endpoint }, 201);
  });

  app.delete("/api/endpoints/:id", (c) => {
    const id = c.req.param("id");
    const result = db.prepare("DELETE FROM endpoints WHERE id = ?").run(id);
    if (Number(result.changes) === 0) {
      return c.json({ error: "Endpoint not found" }, 404);
    }
    return c.json({ deleted: true, id });
  });

  app.post("/api/endpoints/:id/test-event", async (c) => {
    const id = c.req.param("id");
    const endpoint = getEndpointById(db, id);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    const body = await readOptionalJsonBody(c);
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    const scenario = typeof body.scenario === "string" ? body.scenario : "paid";
    const payload = buildProviderPayload(endpoint.provider, {
      customerEmail:
        typeof body.customerEmail === "string" ? body.customerEmail : undefined,
      customerId: typeof body.customerId === "string" ? body.customerId : undefined,
      planId: typeof body.planId === "string" ? body.planId : undefined,
      billingStatus: scenario === "canceled" ? "canceled" : "active",
    });

    const rawBody = JSON.stringify(payload);
    const signed = signPayload(endpoint.provider, rawBody, endpoint.signingSecret);
    const baseUrl = resolveBaseUrl(c.req.url);
    const ingestUrl = `${baseUrl}/ingest/${endpoint.ingestKey}`;

    const signatureValue =
      scenario === "invalid_signature"
        ? endpoint.provider === "stripe"
          ? `t=${Math.floor(Date.now() / 1000)},v1=${"0".repeat(64)}`
          : "0".repeat(64)
        : signed.headerValue;

    const response = await fetcher(ingestUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [signed.headerName]: signatureValue,
      },
      body: rawBody,
    });

    const data = (await response.json()) as Record<string, unknown>;
    return c.json(data, response.status as 200 | 401 | 500);
  });

  app.get("/api/events", (c) => {
    const endpointId = c.req.query("endpointId")?.trim();
    const status = c.req.query("status")?.trim();
    const provider = c.req.query("provider")?.trim();
    const q = c.req.query("q")?.trim();
    const rawLimit = Number(c.req.query("limit") ?? 100);
    const limit =
      Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(Math.floor(rawLimit), 500) : 100;

    const conditions: string[] = [];
    const params: Array<string | number> = [];

    if (endpointId) {
      conditions.push("endpoint_id = ?");
      params.push(endpointId);
    }
    if (status) {
      conditions.push("delivery_status = ?");
      params.push(status);
    }
    if (provider) {
      conditions.push("provider = ?");
      params.push(provider);
    }
    if (q) {
      const pattern = `%${q.toLowerCase()}%`;
      conditions.push(
        `(LOWER(COALESCE(customer_email, '')) LIKE ?
          OR LOWER(COALESCE(customer_id, '')) LIKE ?
          OR LOWER(event_type) LIKE ?
          OR LOWER(COALESCE(provider_event_id, '')) LIKE ?
          OR LOWER(COALESCE(plan_id, '')) LIKE ?
          OR LOWER(id) LIKE ?)`,
      );
      params.push(pattern, pattern, pattern, pattern, pattern, pattern);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    params.push(limit);

    const rows = db
      .prepare(
        `SELECT * FROM webhook_events ${whereClause} ORDER BY created_at DESC, rowid DESC LIMIT ?`,
      )
      .all(...params) as unknown as WebhookEventSqlRow[];

    return c.json({
      events: rows.map(mapEventRow),
    });
  });

  app.get("/api/events/:id", (c) => {
    const id = c.req.param("id");
    const event = getEventById(db, id);
    if (!event) {
      return c.json({ error: "Event not found" }, 404);
    }
    const attempts = getEventAttempts(db, event.id);
    return c.json({ event, attempts });
  });

  app.post("/api/events/:id/replay", async (c) => {
    const id = c.req.param("id");
    const event = getEventById(db, id);
    if (!event) {
      return c.json({ error: "Event not found" }, 404);
    }

    const endpoint = getEndpointById(db, event.endpointId);
    if (!endpoint) {
      return c.json({ error: "Parent endpoint not found" }, 404);
    }

    const body = await readOptionalJsonBody(c);
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    let overrideTargetUrl: string | undefined;
    if (typeof body.targetUrl === "string" && body.targetUrl.trim().length > 0) {
      const parsed = parseHttpUrl(body.targetUrl);
      if (!parsed) {
        return c.json({ error: "targetUrl must be a valid http:// or https:// URL" }, 400);
      }
      overrideTargetUrl = parsed;
    }

    const triggerSource =
      typeof body.triggerSource === "string" && body.triggerSource.trim().length > 0
        ? body.triggerSource.trim()
        : overrideTargetUrl
          ? "localhost_replay"
          : "manual";

    const result = await forwardEvent(db, event, {
      targetUrl: overrideTargetUrl ?? endpoint.targetUrl,
      triggerSource,
      fetcher,
    });

    return c.json({
      ok: result.attempt.ok,
      event: result.event,
      attempt: result.attempt,
    });
  });

  app.post("/api/endpoints/:id/drift-audit", async (c) => {
    const id = c.req.param("id");
    const endpoint = getEndpointById(db, id);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    const body = await readOptionalJsonBody(c);
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    let appSnapshot: AppEntitlementRecord[] | null = null;

    if (body.appSnapshot !== undefined) {
      appSnapshot = normalizeSnapshotArray(body.appSnapshot);
      if (!appSnapshot) {
        return c.json({ error: "appSnapshot must be an array of entitlement records" }, 400);
      }
    } else if (endpoint.snapshotUrl) {
      try {
        const headers: Record<string, string> = {
          Accept: "application/json",
        };
        if (endpoint.snapshotAuthToken) {
          headers.Authorization = `Bearer ${endpoint.snapshotAuthToken}`;
        }
        const response = await fetcher(endpoint.snapshotUrl, {
          method: "GET",
          headers,
          signal: AbortSignal.timeout(10_000),
        });
        if (!response.ok) {
          return c.json(
            { error: `Snapshot URL returned HTTP ${response.status}` },
            502,
          );
        }
        const snapshotPayload = (await response.json()) as unknown;
        appSnapshot = normalizeSnapshotArray(snapshotPayload);
        if (!appSnapshot) {
          return c.json(
            { error: "Snapshot URL returned an unrecognized entitlement format" },
            502,
          );
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return c.json({ error: `Failed to fetch snapshotUrl: ${message}` }, 502);
      }
    } else {
      return c.json(
        { error: "Endpoint has no snapshotUrl and no appSnapshot was provided" },
        400,
      );
    }

    const audit = runDriftAudit(db, endpoint.id, appSnapshot);
    return c.json({ audit });
  });

  app.get("/api/endpoints/:id/drift-audits", (c) => {
    const id = c.req.param("id");
    const endpoint = getEndpointById(db, id);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }
    return c.json({
      audits: listDriftAudits(db, endpoint.id),
    });
  });

  app.post("/api/demo/seed", async (c) => {
    const baseUrl = resolveBaseUrl(c.req.url);
    const result = await seedDemoIncident({ db, demoState, fetcher }, baseUrl);
    return c.json(result, 201);
  });

  mountDemoRoutes(app, demoState);

  app.use("*", createStaticMiddleware(options.staticDir));

  return app;
}
