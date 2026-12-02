import { randomBytes, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Hono } from "hono";
import {
  createApiKeyRecord,
  createAuthService,
  isValidWorkspaceRole,
  revokeApiKey,
  type AuthContext,
  type AuthMode,
} from "./auth.ts";
import { encryptSecret, getSecretLast4 } from "./crypto.ts";
import type { MasterKeyInput } from "./crypto.ts";
import {
  enqueueDeliveryJob,
  getDeliveryJobById,
  getEndpointByIdForWorkspace,
  getEndpointByIngestKey,
  getEndpointProviderApiKey,
  getEndpointSecondarySecret,
  getEndpointSecret,
  getEndpointSnapshotAuthToken,
  getEventAttempts,
  getEventById,
  getEventByIdForWorkspace,
  getLatestDeliveryJobForEvent,
  listApiKeysForWorkspace,
  listAuditLogsForWorkspace,
  listDriftAudits,
  listEndpointsForWorkspace,
  mapEventRow,
  toEndpointPublicView,
  writeAuditLog,
} from "./db.ts";
import type { WebhookEventSqlRow } from "./db.ts";
import { createDemoState, mountDemoRoutes, seedDemoIncident } from "./demo.ts";
import type { DemoState } from "./demo.ts";
import {
  EgressBlockedError,
  resolveEgressMode,
  safeOutboundFetch,
  validateOutboundUrl,
} from "./egress.ts";
import type { DnsLookupFn, EgressMode } from "./egress.ts";
import { forwardEvent } from "./forwarder.ts";
import {
  buildProviderPayload,
  normalizeBillingEvent,
  signPayload,
  verifySignatureWithRotation,
} from "./providers.ts";
import { runDriftAudit } from "./reconciler.ts";
import { createStaticMiddleware } from "./static.ts";
import {
  fetchProviderSubscriptions,
  ProviderApiError,
  UnsupportedProviderSyncError,
} from "./sync/index.ts";
import { createDeliveryWorker } from "./worker.ts";
import type { DeliveryWorker } from "./worker.ts";
import {
  PROVIDERS,
  type AppEntitlementRecord,
  type DeliveryJobRecord,
  type DriftSourceMode,
  type EndpointRecord,
  type NormalizedBillingEvent,
  type Provider,
  type ProviderEntitlement,
} from "../shared/types.ts";

const MAX_INGEST_BODY_BYTES = 1_048_576;

export interface CreateAppOptions {
  db: DatabaseSync;
  demoState?: DemoState;
  getBaseUrl?: () => string;
  fetcher?: typeof fetch;
  staticDir?: string;
  egressMode?: EgressMode;
  dnsLookup?: DnsLookupFn;
  masterKey?: MasterKeyInput;
  worker?: DeliveryWorker;
  syncIngest?: boolean;
  authMode?: AuthMode;
  sessionSecret?: string;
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

async function readBoundedRawBody(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; rawBody: string } | { ok: false }> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const parsedLength = Number(contentLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      return { ok: false };
    }
  }

  const bodyStream = request.body;
  if (!bodyStream) {
    return { ok: true, rawBody: "" };
  }

  const reader = bodyStream.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  return {
    ok: true,
    rawBody: Buffer.concat(chunks, totalBytes).toString("utf8"),
  };
}

function isUniqueConstraintError(err: unknown): boolean {
  if (!err || typeof err !== "object") {
    return false;
  }
  const record = err as { message?: unknown; errstr?: unknown; errcode?: unknown };
  if (typeof record.message === "string" && record.message.includes("UNIQUE constraint failed")) {
    return true;
  }
  if (typeof record.errstr === "string" && record.errstr.includes("UNIQUE constraint failed")) {
    return true;
  }
  return record.errcode === 2067 || record.errcode === 19;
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

function normalizeProviderSnapshotArray(rawPayload: unknown): ProviderEntitlement[] | null {
  if (!Array.isArray(rawPayload)) {
    return null;
  }

  const normalized: ProviderEntitlement[] = [];
  for (const item of rawPayload) {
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
    const billingStatus =
      typeof rec.billingStatus === "string" && rec.billingStatus.trim().length > 0
        ? rec.billingStatus.trim().toLowerCase()
        : typeof rec.billing_status === "string" && rec.billing_status.trim().length > 0
          ? rec.billing_status.trim().toLowerCase()
          : typeof rec.status === "string" && rec.status.trim().length > 0
            ? rec.status.trim().toLowerCase()
            : "unknown";
    const providerUpdatedAt =
      typeof rec.providerUpdatedAt === "string"
        ? rec.providerUpdatedAt
        : typeof rec.provider_updated_at === "string"
          ? rec.provider_updated_at
          : null;
    const latestEventId =
      typeof rec.latestEventId === "string"
        ? rec.latestEventId
        : typeof rec.latest_event_id === "string"
          ? rec.latest_event_id
          : null;

    normalized.push({
      customerId,
      customerEmail,
      planId,
      billingStatus,
      providerUpdatedAt,
      latestEventId,
    });
  }

  return normalized;
}

function actorFromAuth(auth: AuthContext): {
  actorType: "user" | "api_key" | "system";
  actorId: string | null;
} {
  if (auth.authMethod === "api_key") {
    return { actorType: "api_key", actorId: auth.apiKeyId ?? null };
  }
  if (auth.user) {
    return { actorType: "user", actorId: auth.user.id };
  }
  return { actorType: "system", actorId: null };
}

export function createApp(options: CreateAppOptions): Hono {
  const { db } = options;
  const demoState = options.demoState ?? createDemoState();
  const fetcher = options.fetcher ?? fetch;
  const egressMode = resolveEgressMode(options.egressMode);
  const dnsLookup = options.dnsLookup;
  const masterKey = options.masterKey;
  const syncIngest = options.syncIngest ?? process.env.HOOKLEDGER_SYNC_INGEST === "true";
  const worker =
    options.worker ??
    createDeliveryWorker({
      db,
      fetcher,
      egressMode,
      dnsLookup,
    });

  const auth = createAuthService({
    db,
    authMode: options.authMode,
    masterKey,
    sessionSecret: options.sessionSecret,
  });

  const app = new Hono();

  function resolveBaseUrl(requestUrl: string): string {
    if (options.getBaseUrl) {
      return options.getBaseUrl().replace(/\/+$/, "");
    }
    return new URL(requestUrl).origin;
  }

  async function validateUrlOrError(
    rawUrl: unknown,
    fieldName: string,
  ): Promise<{ ok: true; url: string } | { ok: false; status: 400 | 403; error: string }> {
    const parsed = parseHttpUrl(rawUrl);
    if (!parsed) {
      return {
        ok: false,
        status: 400,
        error: `${fieldName} must be a valid http:// or https:// URL`,
      };
    }
    try {
      await validateOutboundUrl(parsed, { egressMode, dnsLookup });
      return { ok: true, url: parsed };
    } catch (err) {
      if (err instanceof EgressBlockedError) {
        return {
          ok: false,
          status: (err.statusCode === 400 ? 400 : 403) as 400 | 403,
          error: err.message,
        };
      }
      throw err;
    }
  }

  async function resolveAppSnapshot(
    endpoint: EndpointRecord,
    body: Record<string, unknown>,
  ): Promise<
    | { ok: true; records: AppEntitlementRecord[] }
    | { ok: false; status: 400 | 403 | 502; error: string }
  > {
    if (body.appSnapshot !== undefined) {
      const normalized = normalizeSnapshotArray(body.appSnapshot);
      if (!normalized) {
        return {
          ok: false,
          status: 400,
          error: "appSnapshot must be an array of entitlement records",
        };
      }
      return { ok: true, records: normalized };
    }

    if (!endpoint.snapshotUrl) {
      return {
        ok: false,
        status: 400,
        error: "Endpoint has no snapshotUrl and no appSnapshot was provided",
      };
    }

    try {
      const headers: Record<string, string> = {
        Accept: "application/json",
      };
      const snapshotToken = getEndpointSnapshotAuthToken(endpoint, masterKey);
      if (snapshotToken) {
        headers.Authorization = `Bearer ${snapshotToken}`;
      }
      const response = await safeOutboundFetch(
        endpoint.snapshotUrl,
        {
          method: "GET",
          headers,
          signal: AbortSignal.timeout(10_000),
        },
        {
          fetcher,
          egressMode,
          dnsLookup,
        },
      );
      if (!response.ok) {
        return {
          ok: false,
          status: 502,
          error: `Snapshot URL returned HTTP ${response.status}`,
        };
      }
      const snapshotPayload = (await response.json()) as unknown;
      const normalized = normalizeSnapshotArray(snapshotPayload);
      if (!normalized) {
        return {
          ok: false,
          status: 502,
          error: "Snapshot URL returned an unrecognized entitlement format",
        };
      }
      return { ok: true, records: normalized };
    } catch (err) {
      if (err instanceof EgressBlockedError) {
        return {
          ok: false,
          status: (err.statusCode === 400 ? 400 : 403) as 400 | 403,
          error: err.message,
        };
      }
      const message = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        status: 502,
        error: `Failed to fetch snapshotUrl: ${message}`,
      };
    }
  }

  app.get("/api/health", (c) => {
    return c.json({
      ok: true,
      service: "hookledger",
      timestamp: new Date().toISOString(),
    });
  });

  auth.mountAuthRoutes(app);

  app.post("/ingest/:ingestKey", async (c) => {
    const ingestKey = c.req.param("ingestKey");
    const endpoint = getEndpointByIngestKey(db, ingestKey);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    const bodyRead = await readBoundedRawBody(c.req.raw, MAX_INGEST_BODY_BYTES);
    if (!bodyRead.ok) {
      return c.json({ error: "Payload exceeds 1 MiB ingest limit" }, 413);
    }

    // Preserve exact UTF-8 raw bytes before JSON parsing so HMAC checks remain authentic.
    const rawBody = bodyRead.rawBody;
    const rawHeaders = c.req.header();
    const headers: Record<string, string> = {};
    for (const [key, value] of Object.entries(rawHeaders)) {
      headers[key.toLowerCase()] = value;
    }

    const primarySecret = getEndpointSecret(db, endpoint, masterKey);
    const secondarySecret = getEndpointSecondarySecret(endpoint, masterKey);
    const sigResult = verifySignatureWithRotation(
      endpoint.provider,
      rawBody,
      headers,
      primarySecret,
      secondarySecret,
      endpoint.secretRotationExpiresAt,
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

    const normalized: NormalizedBillingEvent = jsonParseFailed
      ? {
          providerEventId: null,
          providerCreatedAt: null,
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

    const eventId = `evt_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const createdAt = new Date().toISOString();
    const headersJson = JSON.stringify(headers);

    if (!sigResult.valid) {
      db.prepare(
        `INSERT INTO webhook_events (
          id, endpoint_id, provider, provider_event_id, provider_created_at, event_type,
          signature_valid, is_duplicate, customer_email, customer_id,
          subscription_id, plan_id, billing_status, amount_cents, currency,
          headers_json, raw_body, delivery_status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'rejected_signature', ?)`,
      ).run(
        eventId,
        endpoint.id,
        endpoint.provider,
        normalized.providerEventId,
        normalized.providerCreatedAt,
        normalized.eventType,
        normalized.customerEmail,
        normalized.customerId,
        normalized.subscriptionId,
        normalized.planId,
        normalized.billingStatus,
        normalized.amountCents,
        normalized.currency,
        headersJson,
        rawBody,
        createdAt,
      );

      const rejectedEvent = getEventById(db, eventId);
      if (!rejectedEvent) {
        return c.json({ error: "Failed to persist webhook event" }, 500);
      }

      return c.json(
        {
          ok: false,
          rejected: true,
          reason: sigResult.reason ?? "Signature verification failed",
          event: rejectedEvent,
        },
        401,
      );
    }

    let isDuplicate = false;
    let duplicateOfEventId: string | null = null;
    let queuedJob: DeliveryJobRecord | null = null;

    const insertEventStmt = db.prepare(
      `INSERT INTO webhook_events (
        id, endpoint_id, provider, provider_event_id, provider_created_at, event_type,
        signature_valid, is_duplicate, customer_email, customer_id,
        subscription_id, plan_id, billing_status, amount_cents, currency,
        headers_json, raw_body, delivery_status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    db.exec("BEGIN IMMEDIATE");
    try {
      try {
        insertEventStmt.run(
          eventId,
          endpoint.id,
          endpoint.provider,
          normalized.providerEventId,
          normalized.providerCreatedAt,
          normalized.eventType,
          0,
          normalized.customerEmail,
          normalized.customerId,
          normalized.subscriptionId,
          normalized.planId,
          normalized.billingStatus,
          normalized.amountCents,
          normalized.currency,
          headersJson,
          rawBody,
          "queued",
          createdAt,
        );

        queuedJob = enqueueDeliveryJob(db, {
          eventId,
          endpointId: endpoint.id,
          maxAttempts: worker.maxAttempts,
          nextRunAt: createdAt,
          createdAt,
        });
      } catch (err) {
        if (!isUniqueConstraintError(err) || !normalized.providerEventId) {
          throw err;
        }

        isDuplicate = true;
        insertEventStmt.run(
          eventId,
          endpoint.id,
          endpoint.provider,
          normalized.providerEventId,
          normalized.providerCreatedAt,
          normalized.eventType,
          1,
          normalized.customerEmail,
          normalized.customerId,
          normalized.subscriptionId,
          normalized.planId,
          normalized.billingStatus,
          normalized.amountCents,
          normalized.currency,
          headersJson,
          rawBody,
          "duplicate",
          createdAt,
        );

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
        duplicateOfEventId = existing?.id ?? null;
      }

      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }

    if (isDuplicate) {
      const dupEvent = getEventById(db, eventId);
      if (!dupEvent) {
        return c.json({ error: "Failed to persist duplicate webhook event" }, 500);
      }
      return c.json({
        ok: true,
        duplicate: true,
        duplicateOfEventId,
        event: dupEvent,
      });
    }

    if (syncIngest) {
      await worker.drainDueJobs();
    } else {
      worker.kick();
    }

    const persistedEvent = getEventById(db, eventId);
    const persistedJob = queuedJob ? getDeliveryJobById(db, queuedJob.id) : null;
    if (!persistedEvent) {
      return c.json({ error: "Failed to persist webhook event" }, 500);
    }

    return c.json(
      {
        ok: true,
        duplicate: false,
        queued: true,
        event: persistedEvent,
        job: persistedJob,
      },
      202,
    );
  });

  app.get("/api/endpoints", auth.requireAuth("readonly"), (c) => {
    const ctxAuth = auth.getAuth(c);
    const endpoints = listEndpointsForWorkspace(db, ctxAuth.workspace.id).map((ep) =>
      toEndpointPublicView(ep, masterKey),
    );
    return c.json({ endpoints });
  });

  app.post("/api/endpoints", auth.requireAuth("member"), async (c) => {
    const ctxAuth = auth.getAuth(c);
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

    const targetCheck = await validateUrlOrError(body.targetUrl ?? body.target_url, "targetUrl");
    if (!targetCheck.ok) {
      return c.json({ error: targetCheck.error }, targetCheck.status);
    }

    const rawSnapshotUrl = body.snapshotUrl ?? body.snapshot_url;
    let snapshotUrl: string | null = null;
    if (typeof rawSnapshotUrl === "string" && rawSnapshotUrl.trim().length > 0) {
      const snapCheck = await validateUrlOrError(rawSnapshotUrl, "snapshotUrl");
      if (!snapCheck.ok) {
        return c.json({ error: snapCheck.error }, snapCheck.status);
      }
      snapshotUrl = snapCheck.url;
    }

    const rawSnapshotToken = body.snapshotAuthToken ?? body.snapshot_auth_token;
    const snapshotAuthToken =
      typeof rawSnapshotToken === "string" && rawSnapshotToken.trim().length > 0
        ? rawSnapshotToken.trim()
        : null;

    const rawProviderApiKey = body.providerApiKey ?? body.provider_api_key;
    const providerApiKey =
      typeof rawProviderApiKey === "string" && rawProviderApiKey.trim().length > 0
        ? rawProviderApiKey.trim()
        : null;

    const rawSecret = body.signingSecret ?? body.signing_secret;
    const signingSecret =
      typeof rawSecret === "string" && rawSecret.trim().length > 0
        ? rawSecret.trim()
        : `whsec_${randomBytes(18).toString("hex")}`;

    const endpointId = `ep_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
    const ingestKey = `ing_${randomBytes(12).toString("hex")}`;
    const createdAt = new Date().toISOString();

    const signingSecretEnc = encryptSecret(signingSecret, `${endpointId}:signing_secret`, {
      masterKey,
    });
    const secretLast4 = getSecretLast4(signingSecret);
    const snapshotAuthTokenEnc = snapshotAuthToken
      ? encryptSecret(snapshotAuthToken, `${endpointId}:snapshot_auth_token`, { masterKey })
      : null;
    const providerApiKeyEnc = providerApiKey
      ? encryptSecret(providerApiKey, `${endpointId}:provider_api_key`, { masterKey })
      : null;
    const providerApiKeyLast4 = providerApiKey ? getSecretLast4(providerApiKey) : null;

    db.prepare(
      `INSERT INTO endpoints (
        id, workspace_id, name, provider, ingest_key, signing_secret, signing_secret_enc,
        secret_last4, provider_api_key_enc, provider_api_key_last4,
        target_url, snapshot_url, snapshot_auth_token, snapshot_auth_token_enc,
        circuit_state, consecutive_failures, created_at
      ) VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, NULL, ?, 'closed', 0, ?)`,
    ).run(
      endpointId,
      ctxAuth.workspace.id,
      name,
      body.provider,
      ingestKey,
      signingSecretEnc,
      secretLast4,
      providerApiKeyEnc,
      providerApiKeyLast4,
      targetCheck.url,
      snapshotUrl,
      snapshotAuthTokenEnc,
      createdAt,
    );

    const endpoint = getEndpointByIdForWorkspace(db, endpointId, ctxAuth.workspace.id);
    if (!endpoint) {
      return c.json({ error: "Failed to persist endpoint" }, 500);
    }

    const actor = actorFromAuth(ctxAuth);
    writeAuditLog(db, {
      workspaceId: ctxAuth.workspace.id,
      actorType: actor.actorType,
      actorId: actor.actorId,
      action: "endpoint.created",
      resourceType: "endpoint",
      resourceId: endpoint.id,
      metadata: { provider: endpoint.provider },
    });

    return c.json(
      {
        endpoint: toEndpointPublicView(endpoint, masterKey),
        plaintextSigningSecret: signingSecret,
      },
      201,
    );
  });

  app.patch("/api/endpoints/:id", auth.requireAuth("member"), async (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const endpoint = getEndpointByIdForWorkspace(db, id, ctxAuth.workspace.id);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    const body = await readOptionalJsonBody(c);
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    const sets: string[] = [];
    const params: Array<string | null> = [];
    const updatedFields: string[] = [];

    if ("name" in body) {
      const name = typeof body.name === "string" ? body.name.trim() : "";
      if (!name) {
        return c.json({ error: "Endpoint name cannot be empty" }, 400);
      }
      sets.push("name = ?");
      params.push(name);
      updatedFields.push("name");
    }

    if ("targetUrl" in body || "target_url" in body) {
      const rawTargetUrl = "targetUrl" in body ? body.targetUrl : body.target_url;
      const targetCheck = await validateUrlOrError(rawTargetUrl, "targetUrl");
      if (!targetCheck.ok) {
        return c.json({ error: targetCheck.error }, targetCheck.status);
      }
      sets.push("target_url = ?");
      params.push(targetCheck.url);
      updatedFields.push("targetUrl");
    }

    if ("snapshotUrl" in body || "snapshot_url" in body) {
      const rawSnapshotUrl = "snapshotUrl" in body ? body.snapshotUrl : body.snapshot_url;
      if (rawSnapshotUrl === null || (typeof rawSnapshotUrl === "string" && rawSnapshotUrl.trim() === "")) {
        sets.push("snapshot_url = ?");
        params.push(null);
      } else {
        const snapCheck = await validateUrlOrError(rawSnapshotUrl, "snapshotUrl");
        if (!snapCheck.ok) {
          return c.json({ error: snapCheck.error }, snapCheck.status);
        }
        sets.push("snapshot_url = ?");
        params.push(snapCheck.url);
      }
      updatedFields.push("snapshotUrl");
    }

    if ("snapshotAuthToken" in body || "snapshot_auth_token" in body) {
      const rawToken =
        "snapshotAuthToken" in body ? body.snapshotAuthToken : body.snapshot_auth_token;
      if (rawToken === null || (typeof rawToken === "string" && rawToken.trim() === "")) {
        sets.push("snapshot_auth_token = NULL", "snapshot_auth_token_enc = ?");
        params.push(null);
      } else if (typeof rawToken === "string") {
        const enc = encryptSecret(rawToken.trim(), `${endpoint.id}:snapshot_auth_token`, {
          masterKey,
        });
        sets.push("snapshot_auth_token = NULL", "snapshot_auth_token_enc = ?");
        params.push(enc);
      } else {
        return c.json({ error: "snapshotAuthToken must be a string or null" }, 400);
      }
      updatedFields.push("snapshotAuthToken");
    }

    if ("providerApiKey" in body || "provider_api_key" in body) {
      const rawApiKey = "providerApiKey" in body ? body.providerApiKey : body.provider_api_key;
      if (rawApiKey === null || (typeof rawApiKey === "string" && rawApiKey.trim() === "")) {
        sets.push("provider_api_key_enc = ?", "provider_api_key_last4 = ?");
        params.push(null, null);
      } else if (typeof rawApiKey === "string") {
        const trimmedKey = rawApiKey.trim();
        const enc = encryptSecret(trimmedKey, `${endpoint.id}:provider_api_key`, {
          masterKey,
        });
        sets.push("provider_api_key_enc = ?", "provider_api_key_last4 = ?");
        params.push(enc, getSecretLast4(trimmedKey));
      } else {
        return c.json({ error: "providerApiKey must be a string or null" }, 400);
      }
      updatedFields.push("providerApiKey");
    }

    if (sets.length > 0) {
      params.push(endpoint.id, ctxAuth.workspace.id);
      db.prepare(
        `UPDATE endpoints SET ${sets.join(", ")} WHERE id = ? AND workspace_id = ?`,
      ).run(...params);

      const actor = actorFromAuth(ctxAuth);
      writeAuditLog(db, {
        workspaceId: ctxAuth.workspace.id,
        actorType: actor.actorType,
        actorId: actor.actorId,
        action: "endpoint.updated",
        resourceType: "endpoint",
        resourceId: endpoint.id,
        metadata: { fields: updatedFields },
      });
    }

    const updated = getEndpointByIdForWorkspace(db, endpoint.id, ctxAuth.workspace.id);
    if (!updated) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    return c.json({
      endpoint: toEndpointPublicView(updated, masterKey),
    });
  });

  app.post("/api/endpoints/:id/reveal-secret", auth.requireAuth("owner"), (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const endpoint = getEndpointByIdForWorkspace(db, id, ctxAuth.workspace.id);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    const signingSecret = getEndpointSecret(db, endpoint, masterKey);
    const actor = actorFromAuth(ctxAuth);
    writeAuditLog(db, {
      workspaceId: ctxAuth.workspace.id,
      actorType: actor.actorType,
      actorId: actor.actorId,
      action: "endpoint.reveal_secret",
      resourceType: "endpoint",
      resourceId: endpoint.id,
    });

    return c.json({
      id: endpoint.id,
      signingSecret,
    });
  });

  app.post("/api/endpoints/:id/rotate-secret", auth.requireAuth("owner"), async (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const endpoint = getEndpointByIdForWorkspace(db, id, ctxAuth.workspace.id);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    const body = await readOptionalJsonBody(c);
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    const rawNewSecret = body.newSigningSecret ?? body.new_signing_secret;
    const newSigningSecret =
      typeof rawNewSecret === "string" && rawNewSecret.trim().length > 0
        ? rawNewSecret.trim()
        : `whsec_${randomBytes(18).toString("hex")}`;

    const rawOverlap = body.overlapHours ?? body.overlap_hours;
    const overlapHours = rawOverlap === undefined ? 24 : Number(rawOverlap);
    if (!Number.isFinite(overlapHours) || overlapHours < 0 || overlapHours > 720) {
      return c.json({ error: "overlapHours must be between 0 and 720" }, 400);
    }

    const currentPlaintext = getEndpointSecret(db, endpoint, masterKey);
    const secondarySigningSecretEnc = encryptSecret(
      currentPlaintext,
      `${endpoint.id}:secondary_signing_secret`,
      { masterKey },
    );
    const signingSecretEnc = encryptSecret(
      newSigningSecret,
      `${endpoint.id}:signing_secret`,
      { masterKey },
    );
    const secondaryExpiresAt = new Date(Date.now() + overlapHours * 3_600_000).toISOString();
    const secretLast4 = getSecretLast4(newSigningSecret);

    db.prepare(
      `UPDATE endpoints
       SET signing_secret = '',
           signing_secret_enc = ?,
           secondary_signing_secret_enc = ?,
           secret_rotation_expires_at = ?,
           secret_last4 = ?
       WHERE id = ? AND workspace_id = ?`,
    ).run(
      signingSecretEnc,
      secondarySigningSecretEnc,
      secondaryExpiresAt,
      secretLast4,
      endpoint.id,
      ctxAuth.workspace.id,
    );

    const updated = getEndpointByIdForWorkspace(db, endpoint.id, ctxAuth.workspace.id);
    if (!updated) {
      return c.json({ error: "Failed to update endpoint secret" }, 500);
    }

    const actor = actorFromAuth(ctxAuth);
    writeAuditLog(db, {
      workspaceId: ctxAuth.workspace.id,
      actorType: actor.actorType,
      actorId: actor.actorId,
      action: "endpoint.rotate_secret",
      resourceType: "endpoint",
      resourceId: endpoint.id,
      metadata: { overlapHours },
    });

    return c.json({
      endpoint: toEndpointPublicView(updated, masterKey),
      plaintextSigningSecret: newSigningSecret,
      secondaryExpiresAt,
    });
  });

  app.delete("/api/endpoints/:id", auth.requireAuth("owner"), (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const result = db
      .prepare("DELETE FROM endpoints WHERE id = ? AND workspace_id = ?")
      .run(id, ctxAuth.workspace.id);
    if (Number(result.changes) === 0) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    const actor = actorFromAuth(ctxAuth);
    writeAuditLog(db, {
      workspaceId: ctxAuth.workspace.id,
      actorType: actor.actorType,
      actorId: actor.actorId,
      action: "endpoint.deleted",
      resourceType: "endpoint",
      resourceId: id,
    });

    return c.json({ deleted: true, id });
  });

  app.post("/api/endpoints/:id/test-event", auth.requireAuth("member"), async (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const endpoint = getEndpointByIdForWorkspace(db, id, ctxAuth.workspace.id);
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
    const signingSecret = getEndpointSecret(db, endpoint, masterKey);
    const signed = signPayload(endpoint.provider, rawBody, signingSecret);
    const baseUrl = resolveBaseUrl(c.req.url);
    const ingestUrl = `${baseUrl}/ingest/${endpoint.ingestKey}`;

    const signatureValue =
      scenario === "invalid_signature"
        ? endpoint.provider === "stripe"
          ? `t=${Math.floor(Date.now() / 1000)},v1=${"0".repeat(64)}`
          : endpoint.provider === "paddle"
            ? `ts=${Math.floor(Date.now() / 1000)};h1=${"0".repeat(64)}`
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
    return c.json(data, response.status as 200 | 202 | 400 | 401 | 413 | 500);
  });

  app.get("/api/events", auth.requireAuth("readonly"), (c) => {
    const ctxAuth = auth.getAuth(c);
    const endpointId = c.req.query("endpointId")?.trim();
    const status = c.req.query("status")?.trim();
    const provider = c.req.query("provider")?.trim();
    const q = c.req.query("q")?.trim();
    const rawLimit = Number(c.req.query("limit") ?? 100);
    const limit =
      Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(Math.floor(rawLimit), 500) : 100;

    const conditions: string[] = ["e.workspace_id = ?"];
    const params: Array<string | number> = [ctxAuth.workspace.id];

    if (endpointId) {
      conditions.push("we.endpoint_id = ?");
      params.push(endpointId);
    }
    if (status) {
      conditions.push("we.delivery_status = ?");
      params.push(status);
    }
    if (provider) {
      conditions.push("we.provider = ?");
      params.push(provider);
    }
    if (q) {
      const pattern = `%${q.toLowerCase()}%`;
      conditions.push(
        `(LOWER(COALESCE(we.customer_email, '')) LIKE ?
          OR LOWER(COALESCE(we.customer_id, '')) LIKE ?
          OR LOWER(we.event_type) LIKE ?
          OR LOWER(COALESCE(we.provider_event_id, '')) LIKE ?
          OR LOWER(COALESCE(we.plan_id, '')) LIKE ?
          OR LOWER(we.id) LIKE ?)`,
      );
      params.push(pattern, pattern, pattern, pattern, pattern, pattern);
    }

    const whereClause = `WHERE ${conditions.join(" AND ")}`;
    params.push(limit);

    const rows = db
      .prepare(
        `SELECT we.*
         FROM webhook_events we
         JOIN endpoints e ON e.id = we.endpoint_id
         ${whereClause}
         ORDER BY we.created_at DESC, we.rowid DESC
         LIMIT ?`,
      )
      .all(...params) as unknown as WebhookEventSqlRow[];

    return c.json({
      events: rows.map(mapEventRow),
    });
  });

  app.get("/api/events/:id", auth.requireAuth("readonly"), (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const event = getEventByIdForWorkspace(db, id, ctxAuth.workspace.id);
    if (!event) {
      return c.json({ error: "Event not found" }, 404);
    }
    const attempts = getEventAttempts(db, event.id);
    const deliveryJob = getLatestDeliveryJobForEvent(db, event.id);
    return c.json({ event, attempts, deliveryJob });
  });

  app.post("/api/events/:id/replay", auth.requireAuth("member"), async (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const event = getEventByIdForWorkspace(db, id, ctxAuth.workspace.id);
    if (!event) {
      return c.json({ error: "Event not found" }, 404);
    }

    const endpoint = getEndpointByIdForWorkspace(db, event.endpointId, ctxAuth.workspace.id);
    if (!endpoint) {
      return c.json({ error: "Parent endpoint not found" }, 404);
    }

    const body = await readOptionalJsonBody(c);
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    let overrideTargetUrl: string | undefined;
    if (typeof body.targetUrl === "string" && body.targetUrl.trim().length > 0) {
      const targetCheck = await validateUrlOrError(body.targetUrl, "targetUrl");
      if (!targetCheck.ok) {
        return c.json({ error: targetCheck.error }, targetCheck.status);
      }
      overrideTargetUrl = targetCheck.url;
    }

    const resolvedTargetUrl = overrideTargetUrl ?? endpoint.targetUrl;
    const resolvedCheck = await validateUrlOrError(resolvedTargetUrl, "targetUrl");
    if (!resolvedCheck.ok) {
      return c.json({ error: resolvedCheck.error }, resolvedCheck.status);
    }

    const triggerSource =
      typeof body.triggerSource === "string" && body.triggerSource.trim().length > 0
        ? body.triggerSource.trim()
        : overrideTargetUrl
          ? "localhost_replay"
          : "manual";

    const result = await forwardEvent(db, event, {
      targetUrl: resolvedCheck.url,
      triggerSource,
      fetcher,
      egressMode,
      dnsLookup,
    });

    return c.json({
      ok: result.attempt.ok,
      event: result.event,
      attempt: result.attempt,
    });
  });

  app.post("/api/endpoints/:id/drift-audit", auth.requireAuth("member"), async (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const endpoint = getEndpointByIdForWorkspace(db, id, ctxAuth.workspace.id);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    const body = await readOptionalJsonBody(c);
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    const snap = await resolveAppSnapshot(endpoint, body);
    if (!snap.ok) {
      return c.json({ error: snap.error }, snap.status);
    }

    const audit = runDriftAudit(db, endpoint.id, snap.records, {
      sourceMode: "webhook_ledger",
    });
    return c.json({ audit });
  });

  app.post("/api/endpoints/:id/provider-sync", auth.requireAuth("member"), async (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const endpoint = getEndpointByIdForWorkspace(db, id, ctxAuth.workspace.id);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }

    const body = await readOptionalJsonBody(c);
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    const rawSourceMode = body.sourceMode ?? body.source_mode;
    let sourceMode: DriftSourceMode = "hybrid";
    if (rawSourceMode !== undefined) {
      if (rawSourceMode === "provider_api" || rawSourceMode === "hybrid") {
        sourceMode = rawSourceMode;
      } else {
        return c.json({ error: 'sourceMode must be "hybrid" or "provider_api"' }, 400);
      }
    }

    let providerRecords: ProviderEntitlement[];
    const rawProviderSnapshot = body.providerSnapshot ?? body.provider_snapshot;
    if (rawProviderSnapshot !== undefined) {
      const normalized = normalizeProviderSnapshotArray(rawProviderSnapshot);
      if (!normalized) {
        return c.json(
          { error: "providerSnapshot must be an array of entitlement records" },
          400,
        );
      }
      providerRecords = normalized;
    } else {
      const inlineApiKey =
        typeof (body.providerApiKey ?? body.provider_api_key) === "string"
          ? String(body.providerApiKey ?? body.provider_api_key).trim()
          : "";
      const apiKey = inlineApiKey || getEndpointProviderApiKey(endpoint, masterKey);
      if (!apiKey) {
        return c.json(
          {
            error:
              "Endpoint has no provider API key configured and no providerSnapshot was provided",
          },
          400,
        );
      }

      try {
        providerRecords = await fetchProviderSubscriptions(endpoint.provider, apiKey, {
          fetcher,
        });
      } catch (err) {
        if (err instanceof UnsupportedProviderSyncError) {
          return c.json({ error: err.message }, 400);
        }
        if (err instanceof ProviderApiError) {
          return c.json({ error: err.message }, 502);
        }
        const message = err instanceof Error ? err.message : String(err);
        return c.json({ error: `Provider API sync failed: ${message}` }, 502);
      }
    }

    const snap = await resolveAppSnapshot(endpoint, body);
    if (!snap.ok) {
      return c.json({ error: snap.error }, snap.status);
    }

    const audit = runDriftAudit(db, endpoint.id, snap.records, {
      sourceMode,
      providerRecords,
    });

    const actor = actorFromAuth(ctxAuth);
    writeAuditLog(db, {
      workspaceId: ctxAuth.workspace.id,
      actorType: actor.actorType,
      actorId: actor.actorId,
      action: "endpoint.provider_sync",
      resourceType: "endpoint",
      resourceId: endpoint.id,
      metadata: {
        sourceMode,
        syncedProviderCount: providerRecords.length,
        auditId: audit.id,
      },
    });

    return c.json({
      audit,
      syncedProviderCount: providerRecords.length,
      sourceMode,
    });
  });

  app.get("/api/endpoints/:id/drift-audits", auth.requireAuth("readonly"), (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const endpoint = getEndpointByIdForWorkspace(db, id, ctxAuth.workspace.id);
    if (!endpoint) {
      return c.json({ error: "Endpoint not found" }, 404);
    }
    return c.json({
      audits: listDriftAudits(db, endpoint.id),
    });
  });

  app.post("/api/demo/seed", auth.requireAuth("member"), async (c) => {
    const ctxAuth = auth.getAuth(c);
    const baseUrl = resolveBaseUrl(c.req.url);
    const result = await seedDemoIncident(
      {
        db,
        demoState,
        fetcher,
        worker,
        masterKey,
        egressMode,
        dnsLookup,
      },
      baseUrl,
      ctxAuth.workspace.id,
    );
    return c.json(result, 201);
  });

  app.get("/api/api-keys", auth.requireAuth("owner"), (c) => {
    const ctxAuth = auth.getAuth(c);
    return c.json({
      apiKeys: listApiKeysForWorkspace(db, ctxAuth.workspace.id),
    });
  });

  app.post("/api/api-keys", auth.requireAuth("owner"), async (c) => {
    const ctxAuth = auth.getAuth(c);
    const body = await readOptionalJsonBody(c);
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    const name = typeof body.name === "string" ? body.name.trim() : "";
    if (!name) {
      return c.json({ error: "API key name is required" }, 400);
    }

    const rawRole = body.role ?? "member";
    if (!isValidWorkspaceRole(rawRole)) {
      return c.json({ error: 'role must be one of: owner, member, readonly' }, 400);
    }

    const created = createApiKeyRecord(db, {
      workspaceId: ctxAuth.workspace.id,
      createdByUserId: ctxAuth.user?.id ?? null,
      name,
      role: rawRole,
    });

    const actor = actorFromAuth(ctxAuth);
    writeAuditLog(db, {
      workspaceId: ctxAuth.workspace.id,
      actorType: actor.actorType,
      actorId: actor.actorId,
      action: "api_key.created",
      resourceType: "api_key",
      resourceId: created.apiKey.id,
      metadata: { name: created.apiKey.name, role: created.apiKey.role },
    });

    return c.json(created, 201);
  });

  app.delete("/api/api-keys/:id", auth.requireAuth("owner"), (c) => {
    const ctxAuth = auth.getAuth(c);
    const id = c.req.param("id");
    const revoked = revokeApiKey(db, id, ctxAuth.workspace.id);
    if (!revoked) {
      return c.json({ error: "API key not found" }, 404);
    }

    const actor = actorFromAuth(ctxAuth);
    writeAuditLog(db, {
      workspaceId: ctxAuth.workspace.id,
      actorType: actor.actorType,
      actorId: actor.actorId,
      action: "api_key.revoked",
      resourceType: "api_key",
      resourceId: id,
    });

    return c.json({ revoked: true, id });
  });

  app.get("/api/audit-logs", auth.requireAuth("owner"), (c) => {
    const ctxAuth = auth.getAuth(c);
    const rawLimit = Number(c.req.query("limit") ?? 100);
    return c.json({
      auditLogs: listAuditLogsForWorkspace(
        db,
        ctxAuth.workspace.id,
        Number.isFinite(rawLimit) ? rawLimit : 100,
      ),
    });
  });

  mountDemoRoutes(app, demoState);

  app.use("*", createStaticMiddleware(options.staticDir));

  return app;
}
