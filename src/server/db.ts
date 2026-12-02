import { mkdirSync } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
  DeliveryAttemptRecord,
  DeliveryStatus,
  DriftAuditRecord,
  DriftItemRecord,
  DriftKind,
  EndpointRecord,
  Provider,
  WebhookEventRecord,
} from "../shared/types.ts";

export interface EndpointSqlRow {
  id: string;
  name: string;
  provider: string;
  ingest_key: string;
  signing_secret: string;
  target_url: string;
  snapshot_url: string | null;
  snapshot_auth_token: string | null;
  created_at: string;
}

export interface WebhookEventSqlRow {
  id: string;
  endpoint_id: string;
  provider: string;
  provider_event_id: string | null;
  event_type: string;
  signature_valid: number;
  is_duplicate: number;
  customer_email: string | null;
  customer_id: string | null;
  subscription_id: string | null;
  plan_id: string | null;
  billing_status: string | null;
  amount_cents: number | null;
  currency: string | null;
  headers_json: string;
  raw_body: string;
  delivery_status: string;
  created_at: string;
}

export interface DeliveryAttemptSqlRow {
  id: string;
  event_id: string;
  target_url: string;
  trigger_source: string;
  http_status: number | null;
  ok: number;
  latency_ms: number;
  response_body: string | null;
  error_message: string | null;
  created_at: string;
}

export interface DriftAuditSqlRow {
  id: string;
  endpoint_id: string;
  total_checked: number;
  synced_count: number;
  churn_risk_count: number;
  revenue_leak_count: number;
  plan_mismatch_count: number;
  created_at: string;
}

export interface DriftItemSqlRow {
  id: string;
  audit_id: string;
  customer_email: string | null;
  customer_id: string;
  provider_plan: string | null;
  provider_status: string | null;
  app_plan: string | null;
  app_status: string | null;
  drift_kind: string;
  latest_event_id: string | null;
  healed_at: string | null;
}

const SCHEMA_SQL = `
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider TEXT NOT NULL,
    ingest_key TEXT NOT NULL UNIQUE,
    signing_secret TEXT NOT NULL,
    target_url TEXT NOT NULL,
    snapshot_url TEXT,
    snapshot_auth_token TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS webhook_events (
    id TEXT PRIMARY KEY,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    provider_event_id TEXT,
    event_type TEXT NOT NULL,
    signature_valid INTEGER NOT NULL,
    is_duplicate INTEGER NOT NULL DEFAULT 0,
    customer_email TEXT,
    customer_id TEXT,
    subscription_id TEXT,
    plan_id TEXT,
    billing_status TEXT,
    amount_cents INTEGER,
    currency TEXT,
    headers_json TEXT NOT NULL,
    raw_body TEXT NOT NULL,
    delivery_status TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS delivery_attempts (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES webhook_events(id) ON DELETE CASCADE,
    target_url TEXT NOT NULL,
    trigger_source TEXT NOT NULL,
    http_status INTEGER,
    ok INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    response_body TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS drift_audits (
    id TEXT PRIMARY KEY,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    total_checked INTEGER NOT NULL,
    synced_count INTEGER NOT NULL,
    churn_risk_count INTEGER NOT NULL,
    revenue_leak_count INTEGER NOT NULL,
    plan_mismatch_count INTEGER NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS drift_items (
    id TEXT PRIMARY KEY,
    audit_id TEXT NOT NULL REFERENCES drift_audits(id) ON DELETE CASCADE,
    customer_email TEXT,
    customer_id TEXT NOT NULL,
    provider_plan TEXT,
    provider_status TEXT,
    app_plan TEXT,
    app_status TEXT,
    drift_kind TEXT NOT NULL,
    latest_event_id TEXT,
    healed_at TEXT
  );

  CREATE INDEX IF NOT EXISTS idx_webhook_events_endpoint_created
    ON webhook_events(endpoint_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_webhook_events_dedupe
    ON webhook_events(endpoint_id, provider_event_id, signature_valid, is_duplicate);
  CREATE INDEX IF NOT EXISTS idx_delivery_attempts_event
    ON delivery_attempts(event_id, created_at ASC);
  CREATE INDEX IF NOT EXISTS idx_drift_audits_endpoint
    ON drift_audits(endpoint_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_drift_items_audit
    ON drift_items(audit_id);
`;

export function createDatabase(dbPath?: string): DatabaseSync {
  const resolvedPath =
    dbPath ?? process.env.HOOKLEDGER_DB_PATH ?? path.resolve(process.cwd(), "data/hookledger.db");

  if (resolvedPath !== ":memory:") {
    mkdirSync(path.dirname(resolvedPath), { recursive: true });
  }

  const db = new DatabaseSync(resolvedPath);
  db.exec(SCHEMA_SQL);
  return db;
}

function parseHeadersJson(headersJson: string): Record<string, string> {
  try {
    const parsed = JSON.parse(headersJson) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const result: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === "string") {
          result[k] = v;
        }
      }
      return result;
    }
  } catch {
    // Ignore malformed JSON and fall back to empty headers object.
  }
  return {};
}

export function mapEndpointRow(row: EndpointSqlRow): EndpointRecord {
  return {
    id: row.id,
    name: row.name,
    provider: row.provider as Provider,
    ingestKey: row.ingest_key,
    signingSecret: row.signing_secret,
    targetUrl: row.target_url,
    snapshotUrl: row.snapshot_url,
    snapshotAuthToken: row.snapshot_auth_token,
    createdAt: row.created_at,
  };
}

export function mapEventRow(row: WebhookEventSqlRow): WebhookEventRecord {
  return {
    id: row.id,
    endpointId: row.endpoint_id,
    provider: row.provider as Provider,
    providerEventId: row.provider_event_id,
    eventType: row.event_type,
    signatureValid: row.signature_valid === 1,
    isDuplicate: row.is_duplicate === 1,
    customerEmail: row.customer_email,
    customerId: row.customer_id,
    subscriptionId: row.subscription_id,
    planId: row.plan_id,
    billingStatus: row.billing_status,
    amountCents: row.amount_cents,
    currency: row.currency,
    headers: parseHeadersJson(row.headers_json),
    rawBody: row.raw_body,
    deliveryStatus: row.delivery_status as DeliveryStatus,
    createdAt: row.created_at,
  };
}

export function mapAttemptRow(row: DeliveryAttemptSqlRow): DeliveryAttemptRecord {
  return {
    id: row.id,
    eventId: row.event_id,
    targetUrl: row.target_url,
    triggerSource: row.trigger_source,
    httpStatus: row.http_status,
    ok: row.ok === 1,
    latencyMs: row.latency_ms,
    responseBody: row.response_body,
    errorMessage: row.error_message,
    createdAt: row.created_at,
  };
}

export function mapDriftItemRow(row: DriftItemSqlRow): DriftItemRecord {
  return {
    id: row.id,
    auditId: row.audit_id,
    customerEmail: row.customer_email,
    customerId: row.customer_id,
    providerPlan: row.provider_plan,
    providerStatus: row.provider_status,
    appPlan: row.app_plan,
    appStatus: row.app_status,
    driftKind: row.drift_kind as DriftKind,
    latestEventId: row.latest_event_id,
    healedAt: row.healed_at,
  };
}

export function mapDriftAuditRow(
  row: DriftAuditSqlRow,
  items: DriftItemRecord[],
): DriftAuditRecord {
  return {
    id: row.id,
    endpointId: row.endpoint_id,
    totalChecked: row.total_checked,
    syncedCount: row.synced_count,
    churnRiskCount: row.churn_risk_count,
    revenueLeakCount: row.revenue_leak_count,
    planMismatchCount: row.plan_mismatch_count,
    createdAt: row.created_at,
    items,
  };
}

export function getEndpointById(db: DatabaseSync, id: string): EndpointRecord | null {
  const row = db
    .prepare("SELECT * FROM endpoints WHERE id = ?")
    .get(id) as EndpointSqlRow | undefined;
  return row ? mapEndpointRow(row) : null;
}

export function getEndpointByIngestKey(db: DatabaseSync, ingestKey: string): EndpointRecord | null {
  const row = db
    .prepare("SELECT * FROM endpoints WHERE ingest_key = ?")
    .get(ingestKey) as EndpointSqlRow | undefined;
  return row ? mapEndpointRow(row) : null;
}

export function listEndpoints(db: DatabaseSync): EndpointRecord[] {
  const rows = db
    .prepare("SELECT * FROM endpoints ORDER BY created_at DESC, rowid DESC")
    .all() as unknown as EndpointSqlRow[];
  return rows.map(mapEndpointRow);
}

export function getEventById(db: DatabaseSync, id: string): WebhookEventRecord | null {
  const row = db
    .prepare("SELECT * FROM webhook_events WHERE id = ?")
    .get(id) as WebhookEventSqlRow | undefined;
  return row ? mapEventRow(row) : null;
}

export function getEventAttempts(db: DatabaseSync, eventId: string): DeliveryAttemptRecord[] {
  const rows = db
    .prepare("SELECT * FROM delivery_attempts WHERE event_id = ? ORDER BY created_at ASC, rowid ASC")
    .all(eventId) as unknown as DeliveryAttemptSqlRow[];
  return rows.map(mapAttemptRow);
}

export function listDriftAudits(db: DatabaseSync, endpointId: string): DriftAuditRecord[] {
  const auditRows = db
    .prepare("SELECT * FROM drift_audits WHERE endpoint_id = ? ORDER BY created_at DESC, rowid DESC")
    .all(endpointId) as unknown as DriftAuditSqlRow[];

  const itemStmt = db.prepare("SELECT * FROM drift_items WHERE audit_id = ? ORDER BY rowid ASC");
  return auditRows.map((auditRow) => {
    const itemRows = itemStmt.all(auditRow.id) as unknown as DriftItemSqlRow[];
    return mapDriftAuditRow(auditRow, itemRows.map(mapDriftItemRow));
  });
}
