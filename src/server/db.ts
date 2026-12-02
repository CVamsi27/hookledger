import { randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { decryptSecret, maskSecret } from "./crypto.ts";
import type { MasterKeyInput } from "./crypto.ts";
import type {
  CircuitState,
  DeliveryAttemptRecord,
  DeliveryJobRecord,
  DeliveryJobStatus,
  DeliveryStatus,
  DriftAuditRecord,
  DriftItemRecord,
  DriftKind,
  EndpointPublicView,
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
  signing_secret_enc: string | null;
  secondary_signing_secret_enc: string | null;
  secret_rotation_expires_at: string | null;
  secret_last4: string | null;
  target_url: string;
  snapshot_url: string | null;
  snapshot_auth_token: string | null;
  snapshot_auth_token_enc: string | null;
  circuit_state: string;
  consecutive_failures: number;
  circuit_opened_at: string | null;
  created_at: string;
}

export interface WebhookEventSqlRow {
  id: string;
  endpoint_id: string;
  provider: string;
  provider_event_id: string | null;
  provider_created_at: string | null;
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

export interface DeliveryJobSqlRow {
  id: string;
  event_id: string;
  endpoint_id: string;
  status: string;
  attempt_count: number;
  max_attempts: number;
  next_run_at: string;
  locked_by: string | null;
  locked_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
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

const TABLES_SQL = `
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;

  CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider TEXT NOT NULL,
    ingest_key TEXT NOT NULL UNIQUE,
    signing_secret TEXT NOT NULL DEFAULT '',
    signing_secret_enc TEXT,
    secondary_signing_secret_enc TEXT,
    secret_rotation_expires_at TEXT,
    secret_last4 TEXT,
    target_url TEXT NOT NULL,
    snapshot_url TEXT,
    snapshot_auth_token TEXT,
    snapshot_auth_token_enc TEXT,
    circuit_state TEXT NOT NULL DEFAULT 'closed',
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    circuit_opened_at TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS webhook_events (
    id TEXT PRIMARY KEY,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    provider_event_id TEXT,
    provider_created_at TEXT,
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

  CREATE TABLE IF NOT EXISTS delivery_jobs (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES webhook_events(id) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 6,
    next_run_at TEXT NOT NULL,
    locked_by TEXT,
    locked_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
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
`;

const INDEXES_SQL = `
  CREATE INDEX IF NOT EXISTS idx_webhook_events_endpoint_created
    ON webhook_events(endpoint_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_webhook_events_dedupe
    ON webhook_events(endpoint_id, provider_event_id, signature_valid, is_duplicate);
  CREATE UNIQUE INDEX IF NOT EXISTS uq_webhook_events_idempotency
    ON webhook_events(endpoint_id, provider_event_id)
    WHERE signature_valid = 1 AND is_duplicate = 0 AND provider_event_id IS NOT NULL;
  CREATE INDEX IF NOT EXISTS idx_delivery_jobs_due
    ON delivery_jobs(status, next_run_at ASC);
  CREATE INDEX IF NOT EXISTS idx_delivery_attempts_event
    ON delivery_attempts(event_id, created_at ASC);
  CREATE INDEX IF NOT EXISTS idx_drift_audits_endpoint
    ON drift_audits(endpoint_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_drift_items_audit
    ON drift_items(audit_id);
`;

function ensureColumn(
  db: DatabaseSync,
  tableName: string,
  columnName: string,
  columnDefinition: string,
): void {
  const columns = db.prepare(`PRAGMA table_info(${tableName})`).all() as Array<{ name: string }>;
  const exists = columns.some((col) => col.name === columnName);
  if (!exists) {
    db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${columnDefinition}`);
  }
}

function ensurePhase1Migrations(db: DatabaseSync): void {
  ensureColumn(db, "endpoints", "signing_secret_enc", "TEXT");
  ensureColumn(db, "endpoints", "secondary_signing_secret_enc", "TEXT");
  ensureColumn(db, "endpoints", "secret_rotation_expires_at", "TEXT");
  ensureColumn(db, "endpoints", "secret_last4", "TEXT");
  ensureColumn(db, "endpoints", "snapshot_auth_token_enc", "TEXT");
  ensureColumn(db, "endpoints", "circuit_state", "TEXT NOT NULL DEFAULT 'closed'");
  ensureColumn(db, "endpoints", "consecutive_failures", "INTEGER NOT NULL DEFAULT 0");
  ensureColumn(db, "endpoints", "circuit_opened_at", "TEXT");
  ensureColumn(db, "webhook_events", "provider_created_at", "TEXT");
}

export function createDatabase(dbPath?: string): DatabaseSync {
  const resolvedPath =
    dbPath ?? process.env.HOOKLEDGER_DB_PATH ?? path.resolve(process.cwd(), "data/hookledger.db");

  if (resolvedPath !== ":memory:") {
    mkdirSync(path.dirname(resolvedPath), { recursive: true });
  }

  const db = new DatabaseSync(resolvedPath);
  db.exec(TABLES_SQL);
  ensurePhase1Migrations(db);
  db.exec(INDEXES_SQL);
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
  const rawState = row.circuit_state;
  const circuitState: CircuitState =
    rawState === "open" || rawState === "half_open" ? rawState : "closed";

  return {
    id: row.id,
    name: row.name,
    provider: row.provider as Provider,
    ingestKey: row.ingest_key,
    signingSecret: row.signing_secret,
    signingSecretEnc: row.signing_secret_enc ?? null,
    secondarySigningSecretEnc: row.secondary_signing_secret_enc ?? null,
    secretRotationExpiresAt: row.secret_rotation_expires_at ?? null,
    secretLast4: row.secret_last4 ?? null,
    targetUrl: row.target_url,
    snapshotUrl: row.snapshot_url,
    snapshotAuthToken: row.snapshot_auth_token,
    snapshotAuthTokenEnc: row.snapshot_auth_token_enc ?? null,
    circuitState,
    consecutiveFailures: Number(row.consecutive_failures ?? 0),
    circuitOpenedAt: row.circuit_opened_at ?? null,
    createdAt: row.created_at,
  };
}

export function mapEventRow(row: WebhookEventSqlRow): WebhookEventRecord {
  return {
    id: row.id,
    endpointId: row.endpoint_id,
    provider: row.provider as Provider,
    providerEventId: row.provider_event_id,
    providerCreatedAt: row.provider_created_at ?? null,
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

export function mapDeliveryJobRow(row: DeliveryJobSqlRow): DeliveryJobRecord {
  return {
    id: row.id,
    eventId: row.event_id,
    endpointId: row.endpoint_id,
    status: row.status as DeliveryJobStatus,
    attemptCount: Number(row.attempt_count),
    maxAttempts: Number(row.max_attempts),
    nextRunAt: row.next_run_at,
    lockedBy: row.locked_by ?? null,
    lockedAt: row.locked_at ?? null,
    lastError: row.last_error ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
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

export function getEndpointSecret(
  db: DatabaseSync,
  endpointOrId: EndpointRecord | string,
  masterKey?: MasterKeyInput,
): string {
  const endpoint =
    typeof endpointOrId === "string" ? getEndpointById(db, endpointOrId) : endpointOrId;
  if (!endpoint) {
    throw new Error(`Endpoint not found: ${String(endpointOrId)}`);
  }

  if (endpoint.signingSecretEnc) {
    return decryptSecret(endpoint.signingSecretEnc, `${endpoint.id}:signing_secret`, {
      masterKey,
    });
  }

  return endpoint.signingSecret;
}

export function getEndpointSecondarySecret(
  endpoint: EndpointRecord,
  masterKey?: MasterKeyInput,
  nowMs: number = Date.now(),
): string | null {
  if (!endpoint.secondarySigningSecretEnc) {
    return null;
  }

  if (endpoint.secretRotationExpiresAt) {
    const expiresMs = Date.parse(endpoint.secretRotationExpiresAt);
    if (Number.isNaN(expiresMs) || expiresMs <= nowMs) {
      return null;
    }
  }

  return decryptSecret(
    endpoint.secondarySigningSecretEnc,
    `${endpoint.id}:secondary_signing_secret`,
    { masterKey },
  );
}

export function getEndpointSnapshotAuthToken(
  endpoint: EndpointRecord,
  masterKey?: MasterKeyInput,
): string | null {
  if (endpoint.snapshotAuthTokenEnc) {
    return decryptSecret(
      endpoint.snapshotAuthTokenEnc,
      `${endpoint.id}:snapshot_auth_token`,
      { masterKey },
    );
  }
  return endpoint.snapshotAuthToken;
}

export function toEndpointPublicView(
  endpoint: EndpointRecord,
  masterKey?: MasterKeyInput,
): EndpointPublicView {
  let signingSecretMasked: string;
  if (endpoint.signingSecretEnc) {
    try {
      const plaintext = decryptSecret(
        endpoint.signingSecretEnc,
        `${endpoint.id}:signing_secret`,
        { masterKey },
      );
      signingSecretMasked = maskSecret(plaintext);
    } catch {
      const fallbackLast4 = endpoint.secretLast4 ?? "";
      signingSecretMasked =
        endpoint.provider === "stripe"
          ? `whsec_••••${fallbackLast4}`
          : `••••${fallbackLast4}`;
    }
  } else if (endpoint.signingSecret) {
    signingSecretMasked = maskSecret(endpoint.signingSecret);
  } else if (endpoint.secretLast4) {
    signingSecretMasked =
      endpoint.provider === "stripe"
        ? `whsec_••••${endpoint.secretLast4}`
        : `••••${endpoint.secretLast4}`;
  } else {
    signingSecretMasked = "••••";
  }

  const hasActiveSecondary =
    Boolean(endpoint.secondarySigningSecretEnc) &&
    (!endpoint.secretRotationExpiresAt ||
      Date.parse(endpoint.secretRotationExpiresAt) > Date.now());

  return {
    id: endpoint.id,
    name: endpoint.name,
    provider: endpoint.provider,
    ingestKey: endpoint.ingestKey,
    signingSecretMasked,
    hasSecondarySecret: hasActiveSecondary,
    secretRotationExpiresAt: endpoint.secretRotationExpiresAt,
    targetUrl: endpoint.targetUrl,
    snapshotUrl: endpoint.snapshotUrl,
    hasSnapshotAuthToken: Boolean(
      endpoint.snapshotAuthTokenEnc || endpoint.snapshotAuthToken,
    ),
    circuitState: endpoint.circuitState,
    consecutiveFailures: endpoint.consecutiveFailures,
    circuitOpenedAt: endpoint.circuitOpenedAt,
    createdAt: endpoint.createdAt,
  };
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

export interface EnqueueDeliveryJobInput {
  id?: string;
  eventId: string;
  endpointId: string;
  maxAttempts?: number;
  nextRunAt?: string;
  createdAt?: string;
}

export function enqueueDeliveryJob(
  db: DatabaseSync,
  input: EnqueueDeliveryJobInput,
): DeliveryJobRecord {
  const id = input.id ?? `job_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const nowIso = input.createdAt ?? new Date().toISOString();
  const nextRunAt = input.nextRunAt ?? nowIso;
  const maxAttempts = input.maxAttempts ?? 6;

  db.prepare(
    `INSERT INTO delivery_jobs (
      id, event_id, endpoint_id, status, attempt_count, max_attempts,
      next_run_at, locked_by, locked_at, last_error, created_at, updated_at
    ) VALUES (?, ?, ?, 'queued', 0, ?, ?, NULL, NULL, NULL, ?, ?)`,
  ).run(id, input.eventId, input.endpointId, maxAttempts, nextRunAt, nowIso, nowIso);

  const inserted = getDeliveryJobById(db, id);
  if (!inserted) {
    throw new Error(`Failed to persist delivery job ${id}`);
  }
  return inserted;
}

export function getDeliveryJobById(db: DatabaseSync, id: string): DeliveryJobRecord | null {
  const row = db
    .prepare("SELECT * FROM delivery_jobs WHERE id = ?")
    .get(id) as DeliveryJobSqlRow | undefined;
  return row ? mapDeliveryJobRow(row) : null;
}

export function getLatestDeliveryJobForEvent(
  db: DatabaseSync,
  eventId: string,
): DeliveryJobRecord | null {
  const row = db
    .prepare(
      "SELECT * FROM delivery_jobs WHERE event_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
    )
    .get(eventId) as DeliveryJobSqlRow | undefined;
  return row ? mapDeliveryJobRow(row) : null;
}

export function listDeliveryJobs(
  db: DatabaseSync,
  filters?: { endpointId?: string; status?: DeliveryJobStatus; limit?: number },
): DeliveryJobRecord[] {
  const conditions: string[] = [];
  const params: Array<string | number> = [];

  if (filters?.endpointId) {
    conditions.push("endpoint_id = ?");
    params.push(filters.endpointId);
  }
  if (filters?.status) {
    conditions.push("status = ?");
    params.push(filters.status);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
  const limit = filters?.limit ?? 100;
  params.push(limit);

  const rows = db
    .prepare(
      `SELECT * FROM delivery_jobs ${whereClause} ORDER BY created_at DESC, rowid DESC LIMIT ?`,
    )
    .all(...params) as unknown as DeliveryJobSqlRow[];
  return rows.map(mapDeliveryJobRow);
}

export function updateDeliveryJob(
  db: DatabaseSync,
  id: string,
  patch: {
    status?: DeliveryJobStatus;
    attemptCount?: number;
    nextRunAt?: string;
    lockedBy?: string | null;
    lockedAt?: string | null;
    lastError?: string | null;
    updatedAt?: string;
  },
): DeliveryJobRecord | null {
  const sets: string[] = [];
  const params: Array<string | number | null> = [];

  if (patch.status !== undefined) {
    sets.push("status = ?");
    params.push(patch.status);
  }
  if (patch.attemptCount !== undefined) {
    sets.push("attempt_count = ?");
    params.push(patch.attemptCount);
  }
  if (patch.nextRunAt !== undefined) {
    sets.push("next_run_at = ?");
    params.push(patch.nextRunAt);
  }
  if (patch.lockedBy !== undefined) {
    sets.push("locked_by = ?");
    params.push(patch.lockedBy);
  }
  if (patch.lockedAt !== undefined) {
    sets.push("locked_at = ?");
    params.push(patch.lockedAt);
  }
  if (patch.lastError !== undefined) {
    sets.push("last_error = ?");
    params.push(patch.lastError);
  }

  sets.push("updated_at = ?");
  params.push(patch.updatedAt ?? new Date().toISOString());
  params.push(id);

  db.prepare(`UPDATE delivery_jobs SET ${sets.join(", ")} WHERE id = ?`).run(...params);
  return getDeliveryJobById(db, id);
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
