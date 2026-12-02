import { randomBytes, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { Hono } from "hono";
import { encryptSecret, getSecretLast4 } from "./crypto.ts";
import type { MasterKeyInput } from "./crypto.ts";
import {
  getEndpointById,
  LOCAL_OSS_WORKSPACE_ID,
  mapEventRow,
  toEndpointPublicView,
} from "./db.ts";
import type { WebhookEventSqlRow } from "./db.ts";
import type { DnsLookupFn, EgressMode } from "./egress.ts";
import { buildProviderPayload, normalizeBillingEvent, signPayload } from "./providers.ts";
import { runDriftAudit } from "./reconciler.ts";
import { createDeliveryWorker } from "./worker.ts";
import type { DeliveryWorker } from "./worker.ts";
import type {
  AppEntitlementRecord,
  DriftAuditRecord,
  EndpointPublicView,
  Provider,
  WebhookEventRecord,
} from "../shared/types.ts";

export interface OneShotFailure {
  status: 500 | 502 | 503;
  error: string;
}

export interface DemoState {
  entitlements: Map<string, AppEntitlementRecord>;
  oneShotFailures: Map<string, OneShotFailure>;
}

export interface DemoSeedContext {
  db: DatabaseSync;
  demoState: DemoState;
  fetcher?: typeof fetch;
  worker?: DeliveryWorker;
  masterKey?: MasterKeyInput;
  egressMode?: EgressMode;
  dnsLookup?: DnsLookupFn;
}

export interface DemoSeedResult {
  endpoint: EndpointPublicView;
  events: WebhookEventRecord[];
  driftAudit: DriftAuditRecord;
}

export function createDemoState(): DemoState {
  return {
    entitlements: new Map(),
    oneShotFailures: new Map(),
  };
}

function detectPayloadProvider(body: Record<string, unknown>): Provider {
  if (typeof body.object === "string" && typeof body.type === "string") {
    return "stripe";
  }
  if (body.meta && typeof body.meta === "object") {
    return "lemonsqueezy";
  }
  if (typeof body.event_type === "string" && typeof body.event_id === "string") {
    return "paddle";
  }
  if (typeof body.event === "string" && body.payload && typeof body.payload === "object") {
    return "razorpay";
  }
  return "generic";
}

export function mountDemoRoutes(app: Hono, demoState: DemoState): void {
  app.post("/demo/saas/webhook", async (c) => {
    let parsed: Record<string, unknown>;
    try {
      parsed = (await c.req.json()) as Record<string, unknown>;
    } catch {
      return c.json({ ok: false, error: "Invalid JSON payload" }, 400);
    }

    const provider = detectPayloadProvider(parsed);
    const normalized = normalizeBillingEvent(provider, parsed);

    if (normalized.providerEventId) {
      const failure = demoState.oneShotFailures.get(normalized.providerEventId);
      if (failure) {
        demoState.oneShotFailures.delete(normalized.providerEventId);
        return c.json(
          {
            ok: false,
            error: failure.error,
            providerEventId: normalized.providerEventId,
          },
          failure.status,
        );
      }
    }

    if (normalized.customerId) {
      const status = (normalized.billingStatus ?? "active").toLowerCase();
      if (status === "canceled" || status === "past_due" || status === "unpaid") {
        demoState.entitlements.set(normalized.customerId, {
          customerId: normalized.customerId,
          customerEmail: normalized.customerEmail,
          planId: "free",
          status: "canceled",
        });
      } else {
        demoState.entitlements.set(normalized.customerId, {
          customerId: normalized.customerId,
          customerEmail: normalized.customerEmail,
          planId: normalized.planId ?? "pro_monthly",
          status,
        });
      }
    }

    return c.json({
      ok: true,
      applied: true,
      customerId: normalized.customerId,
      planId: normalized.planId,
      status: normalized.billingStatus,
    });
  });

  app.get("/demo/saas/entitlements", (c) => {
    return c.json({
      entitlements: Array.from(demoState.entitlements.values()),
    });
  });
}

async function sendSignedStripeEvent(
  fetcher: typeof fetch,
  ingestUrl: string,
  secret: string,
  payload: Record<string, unknown>,
  overrideSignature?: string,
): Promise<Response> {
  const rawBody = JSON.stringify(payload);
  const signed = signPayload("stripe", rawBody, secret);
  return fetcher(ingestUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      [signed.headerName]: overrideSignature ?? signed.headerValue,
    },
    body: rawBody,
  });
}

export async function seedDemoIncident(
  context: DemoSeedContext,
  baseUrl: string,
  workspaceId = LOCAL_OSS_WORKSPACE_ID,
): Promise<DemoSeedResult> {
  const { db, demoState } = context;
  const fetcher = context.fetcher ?? fetch;
  const normalizedBase = baseUrl.replace(/\/+$/, "");

  demoState.entitlements.clear();
  demoState.oneShotFailures.clear();

  const endpointId = `ep_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
  const ingestKey = `ing_demo_${randomBytes(6).toString("hex")}`;
  const signingSecret = `whsec_demo_${randomBytes(12).toString("hex")}`;
  const signingSecretEnc = encryptSecret(signingSecret, `${endpointId}:signing_secret`, {
    masterKey: context.masterKey,
  });
  const secretLast4 = getSecretLast4(signingSecret);
  const targetUrl = `${normalizedBase}/demo/saas/webhook`;
  const snapshotUrl = `${normalizedBase}/demo/saas/entitlements`;
  const createdAt = new Date().toISOString();

  db.prepare(
    `INSERT INTO endpoints (
      id, workspace_id, name, provider, ingest_key, signing_secret, signing_secret_enc,
      secret_last4, target_url, snapshot_url, snapshot_auth_token,
      circuit_state, consecutive_failures, created_at
    ) VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, NULL, 'closed', 0, ?)`,
  ).run(
    endpointId,
    workspaceId,
    "Acme SaaS — Stripe Billing",
    "stripe",
    ingestKey,
    signingSecretEnc,
    secretLast4,
    targetUrl,
    snapshotUrl,
    createdAt,
  );

  const endpoint = getEndpointById(db, endpointId);
  if (!endpoint) {
    throw new Error("Failed to create demo endpoint");
  }

  // Pre-seed drifted SaaS records before simulated delivery failures happen.
  demoState.entitlements.set("cus_orbit_04", {
    customerId: "cus_orbit_04",
    customerEmail: "daniel@orbitanalytics.io",
    planId: "free",
    status: "free",
  });
  demoState.entitlements.set("cus_beacon_05", {
    customerId: "cus_beacon_05",
    customerEmail: "elena@beaconcloud.co",
    planId: "pro_monthly",
    status: "active",
  });

  const churnEventId = "evt_demo_churn_04";
  const leakEventId = "evt_demo_leak_05";
  demoState.oneShotFailures.set(churnEventId, {
    status: 500,
    error: "Simulated Postgres connection timeout while granting pro_monthly entitlement",
  });
  demoState.oneShotFailures.set(leakEventId, {
    status: 503,
    error: "Simulated Redis lock contention while revoking canceled subscription",
  });

  const ingestUrl = `${normalizedBase}/ingest/${ingestKey}`;

  const syncedNorthstarPayload = buildProviderPayload("stripe", {
    providerEventId: "evt_demo_sync_01",
    eventType: "invoice.paid",
    customerId: "cus_northstar_01",
    customerEmail: "maya@northstarlabs.io",
    subscriptionId: "sub_northstar_01",
    planId: "team_annual",
    billingStatus: "active",
    amountCents: 24000,
    currency: "USD",
  });

  const primaryEvents: Array<Record<string, unknown>> = [
    syncedNorthstarPayload,
    buildProviderPayload("stripe", {
      providerEventId: "evt_demo_sync_02",
      eventType: "customer.subscription.updated",
      customerId: "cus_vector_02",
      customerEmail: "liam@vectorops.dev",
      subscriptionId: "sub_vector_02",
      planId: "pro_monthly",
      billingStatus: "active",
      amountCents: 4900,
      currency: "USD",
    }),
    buildProviderPayload("stripe", {
      providerEventId: "evt_demo_sync_03",
      eventType: "invoice.paid",
      customerId: "cus_kestrel_03",
      customerEmail: "priya@kestrelhq.com",
      subscriptionId: "sub_kestrel_03",
      planId: "starter_monthly",
      billingStatus: "active",
      amountCents: 1900,
      currency: "USD",
    }),
    buildProviderPayload("stripe", {
      providerEventId: churnEventId,
      eventType: "invoice.paid",
      customerId: "cus_orbit_04",
      customerEmail: "daniel@orbitanalytics.io",
      subscriptionId: "sub_orbit_04",
      planId: "pro_monthly",
      billingStatus: "active",
      amountCents: 4900,
      currency: "USD",
    }),
    buildProviderPayload("stripe", {
      providerEventId: leakEventId,
      eventType: "customer.subscription.deleted",
      customerId: "cus_beacon_05",
      customerEmail: "elena@beaconcloud.co",
      subscriptionId: "sub_beacon_05",
      planId: "pro_monthly",
      billingStatus: "canceled",
      amountCents: 0,
      currency: "USD",
    }),
  ];

  for (const payload of primaryEvents) {
    await sendSignedStripeEvent(fetcher, ingestUrl, signingSecret, payload);
  }

  // Send 1 invalid-signature probe (rejected before forwarding).
  const probePayload = buildProviderPayload("stripe", {
    providerEventId: "evt_demo_probe_bad_sig",
    eventType: "invoice.paid",
    customerId: "cus_probe_99",
    customerEmail: "probe@untrusted-origin.invalid",
    subscriptionId: "sub_probe_99",
    planId: "enterprise_annual",
    billingStatus: "active",
    amountCents: 99900,
    currency: "USD",
  });
  const nowSec = Math.floor(Date.now() / 1000);
  await sendSignedStripeEvent(
    fetcher,
    ingestUrl,
    signingSecret,
    probePayload,
    `t=${nowSec},v1=${"0".repeat(64)}`,
  );

  // Send 1 duplicate delivery for evt_demo_sync_01 (idempotent no-forward).
  await sendSignedStripeEvent(fetcher, ingestUrl, signingSecret, syncedNorthstarPayload);

  // Drain all queued delivery jobs so initial successes and failures are persisted before drift audit.
  const worker =
    context.worker ??
    createDeliveryWorker({
      db,
      fetcher,
      egressMode: context.egressMode,
      dnsLookup: context.dnsLookup,
    });
  await worker.drainDueJobs();

  // Fetch live snapshot from /demo/saas/entitlements and run the Drift Audit.
  const snapshotResponse = await fetcher(snapshotUrl);
  if (!snapshotResponse.ok) {
    throw new Error(`Demo snapshot endpoint failed with HTTP ${snapshotResponse.status}`);
  }
  const snapshotJson = (await snapshotResponse.json()) as {
    entitlements?: AppEntitlementRecord[];
  };
  const appRecords = Array.isArray(snapshotJson.entitlements)
    ? snapshotJson.entitlements
    : Array.from(demoState.entitlements.values());

  const driftAudit = runDriftAudit(db, endpoint.id, appRecords);

  const eventRows = db
    .prepare("SELECT * FROM webhook_events WHERE endpoint_id = ? ORDER BY created_at DESC, rowid DESC")
    .all(endpoint.id) as unknown as WebhookEventSqlRow[];

  return {
    endpoint: toEndpointPublicView(endpoint, context.masterKey),
    events: eventRows.map(mapEventRow),
    driftAudit,
  };
}
