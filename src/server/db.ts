import { randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { decryptSecret, encryptSecret, getSecretLast4, maskSecret } from "./crypto.ts";
import type { MasterKeyInput } from "./crypto.ts";
import type {
  AlertChannelKind,
  AlertChannelPublicView,
  AlertDeliveryRecord,
  AlertEventKind,
  ApiKeyPublicView,
  AuditLogRecord,
  AuthUser,
  AuthWorkspace,
  CircuitState,
  DeliveryAttemptRecord,
  DeliveryChannel,
  DeliveryJobRecord,
  DeliveryJobStatus,
  DeliveryStatus,
  DriftAuditRecord,
  DriftItemRecord,
  DriftKind,
  DriftScheduleRecord,
  DriftSourceMode,
  EndpointPublicView,
  EndpointRecord,
  Provider,
  TunnelSessionRecord,
  WebhookEventRecord,
  WorkspaceRole,
} from "../shared/types.ts";

export const LOCAL_OSS_WORKSPACE_ID = "ws_local_default";
export const LOCAL_OSS_USER_ID = "usr_local_default";

export interface EndpointSqlRow {
  id: string;
  workspace_id: string;
  name: string;
  provider: string;
  ingest_key: string;
  signing_secret: string;
  signing_secret_enc: string | null;
  secondary_signing_secret_enc: string | null;
  secret_rotation_expires_at: string | null;
  secret_last4: string | null;
  provider_api_key_enc: string | null;
  provider_api_key_last4: string | null;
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
  delivery_channel: string | null;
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
  source_mode: string | null;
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

export interface UserSqlRow {
  id: string;
  email: string;
  name: string | null;
  created_at: string;
}

export interface WorkspaceSqlRow {
  id: string;
  name: string;
  slug: string;
  plan_tier: string;
  created_at: string;
}

export interface WorkspaceMemberSqlRow {
  workspace_id: string;
  user_id: string;
  role: string;
  created_at: string;
}

export interface AuthSessionSqlRow {
  id: string;
  user_id: string;
  workspace_id: string;
  token_hash: string;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
}

export interface AuthMagicLinkSqlRow {
  id: string;
  email: string;
  token_hash: string;
  workspace_id: string | null;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

export interface ApiKeySqlRow {
  id: string;
  workspace_id: string;
  created_by_user_id: string | null;
  name: string;
  key_prefix: string;
  key_hash: string;
  role: string;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface AuditLogSqlRow {
  id: string;
  workspace_id: string;
  actor_type: string;
  actor_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  metadata_json: string;
  created_at: string;
}

export interface TunnelSessionSqlRow {
  id: string;
  workspace_id: string;
  endpoint_id: string;
  api_key_id: string | null;
  local_target_url: string;
  status: string;
  connected_at: string;
  last_heartbeat_at: string;
  disconnected_at: string | null;
}

export interface AlertChannelSqlRow {
  id: string;
  workspace_id: string;
  kind: string;
  label: string;
  target_enc: string;
  target_last4: string;
  signing_secret_enc: string | null;
  enabled: number;
  notify_on_drift: number;
  notify_on_dlq: number;
  created_at: string;
}

export interface AlertDeliverySqlRow {
  id: string;
  workspace_id: string;
  channel_id: string;
  endpoint_id: string | null;
  event_kind: string;
  status: string;
  http_status: number | null;
  error_message: string | null;
  created_at: string;
}

export interface DriftScheduleSqlRow {
  id: string;
  workspace_id: string;
  endpoint_id: string;
  enabled: number;
  interval_minutes: number;
  source_mode: string;
  last_run_at: string | null;
  next_run_at: string;
  last_audit_id: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

const TABLES_SQL = `
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    name TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    plan_tier TEXT NOT NULL DEFAULT 'free',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS workspace_members (
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'member', 'readonly')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, user_id)
  );

  CREATE TABLE IF NOT EXISTS auth_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS auth_magic_links (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'member', 'readonly')),
    last_used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    actor_type TEXT NOT NULL,
    actor_id TEXT,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL DEFAULT 'ws_local_default' REFERENCES workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    provider TEXT NOT NULL,
    ingest_key TEXT NOT NULL UNIQUE,
    signing_secret TEXT NOT NULL DEFAULT '',
    signing_secret_enc TEXT,
    secondary_signing_secret_enc TEXT,
    secret_rotation_expires_at TEXT,
    secret_last4 TEXT,
    provider_api_key_enc TEXT,
    provider_api_key_last4 TEXT,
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
    delivery_channel TEXT NOT NULL DEFAULT 'http',
    target_url TEXT NOT NULL,
    trigger_source TEXT NOT NULL,
    http_status INTEGER,
    ok INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    response_body TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tunnel_sessions (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    api_key_id TEXT,
    local_target_url TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('connected', 'disconnected')),
    connected_at TEXT NOT NULL,
    last_heartbeat_at TEXT NOT NULL,
    disconnected_at TEXT
  );

  CREATE TABLE IF NOT EXISTS alert_channels (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('slack', 'discord', 'webhook', 'email')),
    label TEXT NOT NULL,
    target_enc TEXT NOT NULL,
    target_last4 TEXT NOT NULL,
    signing_secret_enc TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    notify_on_drift INTEGER NOT NULL DEFAULT 1,
    notify_on_dlq INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS alert_deliveries (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL REFERENCES alert_channels(id) ON DELETE CASCADE,
    endpoint_id TEXT,
    event_kind TEXT NOT NULL CHECK (event_kind IN ('drift_detected', 'dead_letter', 'test')),
    status TEXT NOT NULL CHECK (status IN ('sent', 'failed')),
    http_status INTEGER,
    error_message TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS drift_schedules (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL UNIQUE REFERENCES endpoints(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 1,
    interval_minutes INTEGER NOT NULL DEFAULT 1440,
    source_mode TEXT NOT NULL DEFAULT 'webhook_ledger',
    last_run_at TEXT,
    next_run_at TEXT NOT NULL,
    last_audit_id TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS drift_audits (
    id TEXT PRIMARY KEY,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    source_mode TEXT NOT NULL DEFAULT 'webhook_ledger',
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
  CREATE INDEX IF NOT EXISTS idx_endpoints_workspace
    ON endpoints(workspace_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_api_keys_workspace
    ON api_keys(workspace_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_auth_sessions_token_hash
    ON auth_sessions(token_hash);
  CREATE INDEX IF NOT EXISTS idx_auth_magic_links_token_hash
    ON auth_magic_links(token_hash);
  CREATE INDEX IF NOT EXISTS idx_audit_logs_workspace
    ON audit_logs(workspace_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_webhook_events_endpoint_created
    ON webhook_events(endpoint_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_webhook_events_monotonic
    ON webhook_events(endpoint_id, COALESCE(provider_created_at, created_at) ASC, created_at ASC);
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
  CREATE INDEX IF NOT EXISTS idx_tunnel_sessions_workspace
    ON tunnel_sessions(workspace_id, connected_at DESC);
  CREATE INDEX IF NOT EXISTS idx_tunnel_sessions_endpoint
    ON tunnel_sessions(endpoint_id, status);
  CREATE INDEX IF NOT EXISTS idx_alert_channels_workspace
    ON alert_channels(workspace_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_alert_deliveries_workspace
    ON alert_deliveries(workspace_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_drift_schedules_workspace
    ON drift_schedules(workspace_id);
  CREATE INDEX IF NOT EXISTS idx_drift_schedules_due
    ON drift_schedules(enabled, next_run_at ASC);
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

function ensurePhase2Migrations(db: DatabaseSync): void {
  ensureColumn(db, "endpoints", "workspace_id", "TEXT NOT NULL DEFAULT 'ws_local_default'");
  ensureColumn(db, "endpoints", "provider_api_key_enc", "TEXT");
  ensureColumn(db, "endpoints", "provider_api_key_last4", "TEXT");
  ensureColumn(db, "drift_audits", "source_mode", "TEXT NOT NULL DEFAULT 'webhook_ledger'");
}

function ensurePhase3Migrations(db: DatabaseSync): void {
  ensureColumn(db, "delivery_attempts", "delivery_channel", "TEXT NOT NULL DEFAULT 'http'");
}

export function ensureLocalOssWorkspace(db: DatabaseSync): {
  user: AuthUser;
  workspace: AuthWorkspace;
} {
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT OR IGNORE INTO users (id, email, name, created_at)
     VALUES (?, ?, ?, ?)`,
  ).run(LOCAL_OSS_USER_ID, "local@hookledger.dev", "Local OSS Admin", nowIso);

  db.prepare(
    `INSERT OR IGNORE INTO workspaces (id, name, slug, plan_tier, created_at)
     VALUES (?, ?, ?, 'free', ?)`,
  ).run(LOCAL_OSS_WORKSPACE_ID, "Local OSS Workspace", "local-oss", nowIso);

  db.prepare(
    `INSERT OR IGNORE INTO workspace_members (workspace_id, user_id, role, created_at)
     VALUES (?, ?, 'owner', ?)`,
  ).run(LOCAL_OSS_WORKSPACE_ID, LOCAL_OSS_USER_ID, nowIso);

  const userRow = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(LOCAL_OSS_USER_ID) as unknown as UserSqlRow;
  const wsRow = db
    .prepare("SELECT * FROM workspaces WHERE id = ?")
    .get(LOCAL_OSS_WORKSPACE_ID) as unknown as WorkspaceSqlRow;

  return {
    user: {
      id: userRow.id,
      email: userRow.email,
      name: userRow.name,
    },
    workspace: {
      id: wsRow.id,
      name: wsRow.name,
      slug: wsRow.slug,
      role: "owner",
    },
  };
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
  ensurePhase2Migrations(db);
  ensurePhase3Migrations(db);
  db.exec(INDEXES_SQL);
  ensureLocalOssWorkspace(db);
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
    workspaceId: row.workspace_id || LOCAL_OSS_WORKSPACE_ID,
    name: row.name,
    provider: row.provider as Provider,
    ingestKey: row.ingest_key,
    signingSecret: row.signing_secret,
    signingSecretEnc: row.signing_secret_enc ?? null,
    secondarySigningSecretEnc: row.secondary_signing_secret_enc ?? null,
    secretRotationExpiresAt: row.secret_rotation_expires_at ?? null,
    secretLast4: row.secret_last4 ?? null,
    providerApiKeyEnc: row.provider_api_key_enc ?? null,
    providerApiKeyLast4: row.provider_api_key_last4 ?? null,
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
  const deliveryChannel: DeliveryChannel =
    row.delivery_channel === "ws_tunnel" ? "ws_tunnel" : "http";
  return {
    id: row.id,
    eventId: row.event_id,
    deliveryChannel,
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
  const rawMode = row.source_mode;
  const sourceMode: DriftSourceMode =
    rawMode === "provider_api" || rawMode === "hybrid" ? rawMode : "webhook_ledger";

  return {
    id: row.id,
    endpointId: row.endpoint_id,
    sourceMode,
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

export function getEndpointByIdForWorkspace(
  db: DatabaseSync,
  id: string,
  workspaceId: string,
): EndpointRecord | null {
  const row = db
    .prepare("SELECT * FROM endpoints WHERE id = ? AND workspace_id = ?")
    .get(id, workspaceId) as EndpointSqlRow | undefined;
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

export function listEndpointsForWorkspace(
  db: DatabaseSync,
  workspaceId: string,
): EndpointRecord[] {
  const rows = db
    .prepare("SELECT * FROM endpoints WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC")
    .all(workspaceId) as unknown as EndpointSqlRow[];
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

export function getEndpointProviderApiKey(
  endpoint: EndpointRecord,
  masterKey?: MasterKeyInput,
): string | null {
  if (!endpoint.providerApiKeyEnc) {
    return null;
  }
  return decryptSecret(
    endpoint.providerApiKeyEnc,
    `${endpoint.id}:provider_api_key`,
    { masterKey },
  );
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

  const hasProviderApiKey = Boolean(endpoint.providerApiKeyEnc);
  let providerApiKeyMasked: string | null = null;
  if (hasProviderApiKey) {
    if (endpoint.providerApiKeyLast4) {
      providerApiKeyMasked = `••••${endpoint.providerApiKeyLast4}`;
    } else if (endpoint.providerApiKeyEnc) {
      try {
        const decrypted = decryptSecret(
          endpoint.providerApiKeyEnc,
          `${endpoint.id}:provider_api_key`,
          { masterKey },
        );
        providerApiKeyMasked = maskSecret(decrypted);
      } catch {
        providerApiKeyMasked = "••••";
      }
    }
  }

  return {
    id: endpoint.id,
    workspaceId: endpoint.workspaceId,
    name: endpoint.name,
    provider: endpoint.provider,
    ingestKey: endpoint.ingestKey,
    signingSecretMasked,
    hasSecondarySecret: hasActiveSecondary,
    secretRotationExpiresAt: endpoint.secretRotationExpiresAt,
    hasProviderApiKey,
    providerApiKeyMasked,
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

export function getEventByIdForWorkspace(
  db: DatabaseSync,
  id: string,
  workspaceId: string,
): WebhookEventRecord | null {
  const row = db
    .prepare(
      `SELECT we.*
       FROM webhook_events we
       JOIN endpoints e ON e.id = we.endpoint_id
       WHERE we.id = ? AND e.workspace_id = ?`,
    )
    .get(id, workspaceId) as WebhookEventSqlRow | undefined;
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

export function mapApiKeyRow(row: ApiKeySqlRow): ApiKeyPublicView {
  const role: WorkspaceRole =
    row.role === "owner" || row.role === "readonly" ? row.role : "member";
  return {
    id: row.id,
    workspaceId: row.workspace_id,
    name: row.name,
    keyPrefix: row.key_prefix,
    role,
    lastUsedAt: row.last_used_at ?? null,
    revokedAt: row.revoked_at ?? null,
    createdAt: row.created_at,
  };
}

export function listApiKeysForWorkspace(
  db: DatabaseSync,
  workspaceId: string,
): ApiKeyPublicView[] {
  const rows = db
    .prepare("SELECT * FROM api_keys WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC")
    .all(workspaceId) as unknown as ApiKeySqlRow[];
  return rows.map(mapApiKeyRow);
}

export interface WriteAuditLogInput {
  workspaceId: string;
  actorType: "user" | "api_key" | "system";
  actorId: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  metadata?: Record<string, unknown>;
  createdAt?: string;
}

export function writeAuditLog(
  db: DatabaseSync,
  input: WriteAuditLogInput,
): AuditLogRecord {
  const id = `audlog_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const createdAt = input.createdAt ?? new Date().toISOString();
  const metadata = input.metadata ?? {};
  const metadataJson = JSON.stringify(metadata);

  db.prepare(
    `INSERT INTO audit_logs (
      id, workspace_id, actor_type, actor_id, action, resource_type, resource_id, metadata_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.workspaceId,
    input.actorType,
    input.actorId,
    input.action,
    input.resourceType,
    input.resourceId ?? null,
    metadataJson,
    createdAt,
  );

  return {
    id,
    workspaceId: input.workspaceId,
    actorType: input.actorType,
    actorId: input.actorId,
    action: input.action,
    resourceType: input.resourceType,
    resourceId: input.resourceId ?? null,
    metadata,
    createdAt,
  };
}

export function listAuditLogsForWorkspace(
  db: DatabaseSync,
  workspaceId: string,
  limit = 100,
): AuditLogRecord[] {
  const safeLimit = Math.min(Math.max(1, Math.floor(limit)), 500);
  const rows = db
    .prepare(
      "SELECT * FROM audit_logs WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
    )
    .all(workspaceId, safeLimit) as unknown as AuditLogSqlRow[];

  return rows.map((row) => {
    let metadata: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(row.metadata_json) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        metadata = parsed as Record<string, unknown>;
      }
    } catch {
      metadata = {};
    }
    const actorType: "user" | "api_key" | "system" =
      row.actor_type === "api_key" || row.actor_type === "system" ? row.actor_type : "user";
    return {
      id: row.id,
      workspaceId: row.workspace_id,
      actorType,
      actorId: row.actor_id ?? null,
      action: row.action,
      resourceType: row.resource_type,
      resourceId: row.resource_id ?? null,
      metadata,
      createdAt: row.created_at,
    };
  });
}

export function maskAlertTarget(kind: AlertChannelKind, rawTarget: string): string {
  const trimmed = rawTarget.trim();
  if (kind === "email") {
    const atIndex = trimmed.indexOf("@");
    if (atIndex > 0 && atIndex < trimmed.length - 1) {
      const local = trimmed.slice(0, atIndex);
      const domain = trimmed.slice(atIndex + 1);
      return `${local.slice(0, 1)}***@${domain}`;
    }
    return `***${getSecretLast4(trimmed)}`;
  }

  try {
    const parsed = new URL(trimmed);
    const tail = getSecretLast4(parsed.pathname + parsed.search);
    return `${parsed.origin}/••••${tail}`;
  } catch {
    return `••••${getSecretLast4(trimmed)}`;
  }
}

export function mapAlertChannelRow(
  row: AlertChannelSqlRow,
  masterKey?: MasterKeyInput,
): AlertChannelPublicView {
  const kind: AlertChannelKind =
    row.kind === "slack" ||
    row.kind === "discord" ||
    row.kind === "email" ||
    row.kind === "webhook"
      ? row.kind
      : "webhook";

  let targetMasked = `••••${row.target_last4 || ""}`;
  try {
    const plainTarget = decryptSecret(row.target_enc, `${row.id}:alert_target`, {
      masterKey,
    });
    targetMasked = maskAlertTarget(kind, plainTarget);
  } catch {
    targetMasked = `••••${row.target_last4 || ""}`;
  }

  return {
    id: row.id,
    workspaceId: row.workspace_id,
    kind,
    label: row.label,
    targetMasked,
    hasSigningSecret: Boolean(row.signing_secret_enc),
    enabled: row.enabled === 1,
    notifyOnDrift: row.notify_on_drift === 1,
    notifyOnDlq: row.notify_on_dlq === 1,
    createdAt: row.created_at,
  };
}

export function decryptAlertChannelTarget(
  row: AlertChannelSqlRow,
  masterKey?: MasterKeyInput,
): string {
  return decryptSecret(row.target_enc, `${row.id}:alert_target`, { masterKey });
}

export function decryptAlertChannelSigningSecret(
  row: AlertChannelSqlRow,
  masterKey?: MasterKeyInput,
): string | null {
  if (!row.signing_secret_enc) {
    return null;
  }
  return decryptSecret(row.signing_secret_enc, `${row.id}:alert_secret`, { masterKey });
}

export function listAlertChannelRowsForWorkspace(
  db: DatabaseSync,
  workspaceId: string,
): AlertChannelSqlRow[] {
  return db
    .prepare("SELECT * FROM alert_channels WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC")
    .all(workspaceId) as unknown as AlertChannelSqlRow[];
}

export function listAlertChannelsForWorkspace(
  db: DatabaseSync,
  workspaceId: string,
  masterKey?: MasterKeyInput,
): AlertChannelPublicView[] {
  return listAlertChannelRowsForWorkspace(db, workspaceId).map((row) =>
    mapAlertChannelRow(row, masterKey),
  );
}

export function getAlertChannelRowByIdForWorkspace(
  db: DatabaseSync,
  channelId: string,
  workspaceId: string,
): AlertChannelSqlRow | null {
  const row = db
    .prepare("SELECT * FROM alert_channels WHERE id = ? AND workspace_id = ?")
    .get(channelId, workspaceId) as unknown as AlertChannelSqlRow | undefined;
  return row ?? null;
}

export function getAlertChannelByIdForWorkspace(
  db: DatabaseSync,
  channelId: string,
  workspaceId: string,
  masterKey?: MasterKeyInput,
): AlertChannelPublicView | null {
  const row = getAlertChannelRowByIdForWorkspace(db, channelId, workspaceId);
  return row ? mapAlertChannelRow(row, masterKey) : null;
}

export function createAlertChannelRecord(
  db: DatabaseSync,
  input: {
    workspaceId: string;
    kind: AlertChannelKind;
    label: string;
    target: string;
    signingSecret?: string | null;
    enabled?: boolean;
    notifyOnDrift?: boolean;
    notifyOnDlq?: boolean;
    masterKey?: MasterKeyInput;
  },
): AlertChannelPublicView {
  const id = `ach_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
  const targetTrimmed = input.target.trim();
  const targetEnc = encryptSecret(targetTrimmed, `${id}:alert_target`, {
    masterKey: input.masterKey,
  });
  const targetLast4 = getSecretLast4(targetTrimmed);
  const signingSecretTrimmed = input.signingSecret?.trim() || "";
  const signingSecretEnc =
    signingSecretTrimmed.length > 0
      ? encryptSecret(signingSecretTrimmed, `${id}:alert_secret`, {
          masterKey: input.masterKey,
        })
      : null;
  const createdAt = new Date().toISOString();

  db.prepare(
    `INSERT INTO alert_channels (
      id, workspace_id, kind, label, target_enc, target_last4, signing_secret_enc,
      enabled, notify_on_drift, notify_on_dlq, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.workspaceId,
    input.kind,
    input.label.trim(),
    targetEnc,
    targetLast4,
    signingSecretEnc,
    input.enabled === false ? 0 : 1,
    input.notifyOnDrift === false ? 0 : 1,
    input.notifyOnDlq === false ? 0 : 1,
    createdAt,
  );

  const created = getAlertChannelByIdForWorkspace(
    db,
    id,
    input.workspaceId,
    input.masterKey,
  );
  if (!created) {
    throw new Error("Failed to load created alert channel");
  }
  return created;
}

export function updateAlertChannelRecord(
  db: DatabaseSync,
  channelId: string,
  workspaceId: string,
  patch: {
    label?: string;
    target?: string;
    signingSecret?: string | null;
    enabled?: boolean;
    notifyOnDrift?: boolean;
    notifyOnDlq?: boolean;
  },
  masterKey?: MasterKeyInput,
): AlertChannelPublicView | null {
  const existing = getAlertChannelRowByIdForWorkspace(db, channelId, workspaceId);
  if (!existing) {
    return null;
  }

  const sets: string[] = [];
  const params: Array<string | number | null> = [];

  if (patch.label !== undefined) {
    sets.push("label = ?");
    params.push(patch.label.trim());
  }
  if (patch.target !== undefined) {
    const trimmed = patch.target.trim();
    sets.push("target_enc = ?", "target_last4 = ?");
    params.push(
      encryptSecret(trimmed, `${channelId}:alert_target`, { masterKey }),
      getSecretLast4(trimmed),
    );
  }
  if (patch.signingSecret !== undefined) {
    if (patch.signingSecret === null || patch.signingSecret.trim().length === 0) {
      sets.push("signing_secret_enc = ?");
      params.push(null);
    } else {
      sets.push("signing_secret_enc = ?");
      params.push(
        encryptSecret(patch.signingSecret.trim(), `${channelId}:alert_secret`, { masterKey }),
      );
    }
  }
  if (patch.enabled !== undefined) {
    sets.push("enabled = ?");
    params.push(patch.enabled ? 1 : 0);
  }
  if (patch.notifyOnDrift !== undefined) {
    sets.push("notify_on_drift = ?");
    params.push(patch.notifyOnDrift ? 1 : 0);
  }
  if (patch.notifyOnDlq !== undefined) {
    sets.push("notify_on_dlq = ?");
    params.push(patch.notifyOnDlq ? 1 : 0);
  }

  if (sets.length > 0) {
    params.push(channelId, workspaceId);
    db.prepare(
      `UPDATE alert_channels SET ${sets.join(", ")} WHERE id = ? AND workspace_id = ?`,
    ).run(...params);
  }

  return getAlertChannelByIdForWorkspace(db, channelId, workspaceId, masterKey);
}

export function deleteAlertChannelRecord(
  db: DatabaseSync,
  channelId: string,
  workspaceId: string,
): boolean {
  const result = db
    .prepare("DELETE FROM alert_channels WHERE id = ? AND workspace_id = ?")
    .run(channelId, workspaceId);
  return Number(result.changes) === 1;
}

export function recordAlertDelivery(
  db: DatabaseSync,
  input: {
    workspaceId: string;
    channelId: string;
    endpointId?: string | null;
    eventKind: AlertEventKind;
    status: "sent" | "failed";
    httpStatus?: number | null;
    errorMessage?: string | null;
    createdAt?: string;
  },
): AlertDeliveryRecord {
  const id = `adel_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
  const createdAt = input.createdAt ?? new Date().toISOString();
  db.prepare(
    `INSERT INTO alert_deliveries (
      id, workspace_id, channel_id, endpoint_id, event_kind, status, http_status, error_message, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.workspaceId,
    input.channelId,
    input.endpointId ?? null,
    input.eventKind,
    input.status,
    input.httpStatus ?? null,
    input.errorMessage ?? null,
    createdAt,
  );

  return {
    id,
    workspaceId: input.workspaceId,
    channelId: input.channelId,
    endpointId: input.endpointId ?? null,
    eventKind: input.eventKind,
    status: input.status,
    httpStatus: input.httpStatus ?? null,
    errorMessage: input.errorMessage ?? null,
    createdAt,
  };
}

export function listAlertDeliveriesForWorkspace(
  db: DatabaseSync,
  workspaceId: string,
  limit = 50,
): AlertDeliveryRecord[] {
  const safeLimit = Math.min(Math.max(1, Math.floor(limit)), 200);
  const rows = db
    .prepare(
      "SELECT * FROM alert_deliveries WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
    )
    .all(workspaceId, safeLimit) as unknown as AlertDeliverySqlRow[];

  return rows.map((row) => {
    const eventKind: AlertEventKind =
      row.event_kind === "dead_letter" || row.event_kind === "test"
        ? row.event_kind
        : "drift_detected";
    return {
      id: row.id,
      workspaceId: row.workspace_id,
      channelId: row.channel_id,
      endpointId: row.endpoint_id ?? null,
      eventKind,
      status: row.status === "failed" ? "failed" : "sent",
      httpStatus: row.http_status ?? null,
      errorMessage: row.error_message ?? null,
      createdAt: row.created_at,
    };
  });
}

export function mapDriftScheduleRow(row: DriftScheduleSqlRow): DriftScheduleRecord {
  const sourceMode: DriftSourceMode =
    row.source_mode === "provider_api" || row.source_mode === "hybrid"
      ? row.source_mode
      : "webhook_ledger";
  return {
    id: row.id,
    workspaceId: row.workspace_id,
    endpointId: row.endpoint_id,
    enabled: row.enabled === 1,
    intervalMinutes: Number(row.interval_minutes),
    sourceMode,
    lastRunAt: row.last_run_at ?? null,
    nextRunAt: row.next_run_at,
    lastAuditId: row.last_audit_id ?? null,
    lastError: row.last_error ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listDriftSchedulesForWorkspace(
  db: DatabaseSync,
  workspaceId: string,
): DriftScheduleRecord[] {
  const rows = db
    .prepare("SELECT * FROM drift_schedules WHERE workspace_id = ? ORDER BY created_at DESC, rowid DESC")
    .all(workspaceId) as unknown as DriftScheduleSqlRow[];
  return rows.map(mapDriftScheduleRow);
}

export function getDriftScheduleByEndpointForWorkspace(
  db: DatabaseSync,
  endpointId: string,
  workspaceId: string,
): DriftScheduleRecord | null {
  const row = db
    .prepare("SELECT * FROM drift_schedules WHERE endpoint_id = ? AND workspace_id = ?")
    .get(endpointId, workspaceId) as unknown as DriftScheduleSqlRow | undefined;
  return row ? mapDriftScheduleRow(row) : null;
}

export function upsertDriftSchedule(
  db: DatabaseSync,
  input: {
    workspaceId: string;
    endpointId: string;
    enabled?: boolean;
    intervalMinutes?: number;
    sourceMode?: DriftSourceMode;
    nextRunAt?: string;
    now?: Date;
  },
): DriftScheduleRecord {
  const nowDate = input.now ?? new Date();
  const nowIso = nowDate.toISOString();
  const existing = getDriftScheduleByEndpointForWorkspace(db, input.endpointId, input.workspaceId);

  const enabled = input.enabled ?? existing?.enabled ?? true;
  const intervalMinutes = Math.max(
    5,
    Math.floor(input.intervalMinutes ?? existing?.intervalMinutes ?? 1440),
  );
  const sourceMode: DriftSourceMode =
    input.sourceMode ?? existing?.sourceMode ?? "webhook_ledger";
  const nextRunAt =
    input.nextRunAt ??
    new Date(nowDate.getTime() + intervalMinutes * 60_000).toISOString();

  if (existing) {
    db.prepare(
      `UPDATE drift_schedules
       SET enabled = ?, interval_minutes = ?, source_mode = ?, next_run_at = ?, updated_at = ?
       WHERE id = ? AND workspace_id = ?`,
    ).run(
      enabled ? 1 : 0,
      intervalMinutes,
      sourceMode,
      nextRunAt,
      nowIso,
      existing.id,
      input.workspaceId,
    );
  } else {
    const id = `dsch_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
    db.prepare(
      `INSERT INTO drift_schedules (
        id, workspace_id, endpoint_id, enabled, interval_minutes, source_mode,
        last_run_at, next_run_at, last_audit_id, last_error, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL, NULL, ?, ?)`,
    ).run(
      id,
      input.workspaceId,
      input.endpointId,
      enabled ? 1 : 0,
      intervalMinutes,
      sourceMode,
      nextRunAt,
      nowIso,
      nowIso,
    );
  }

  const updated = getDriftScheduleByEndpointForWorkspace(db, input.endpointId, input.workspaceId);
  if (!updated) {
    throw new Error("Failed to load drift schedule after upsert");
  }
  return updated;
}

export function deleteDriftScheduleForWorkspace(
  db: DatabaseSync,
  endpointId: string,
  workspaceId: string,
): boolean {
  const result = db
    .prepare("DELETE FROM drift_schedules WHERE endpoint_id = ? AND workspace_id = ?")
    .run(endpointId, workspaceId);
  return Number(result.changes) === 1;
}

export function mapTunnelSessionRow(row: TunnelSessionSqlRow): TunnelSessionRecord {
  return {
    id: row.id,
    workspaceId: row.workspace_id,
    endpointId: row.endpoint_id,
    localTargetUrl: row.local_target_url,
    status: row.status === "disconnected" ? "disconnected" : "connected",
    connectedAt: row.connected_at,
    lastHeartbeatAt: row.last_heartbeat_at,
    disconnectedAt: row.disconnected_at ?? null,
  };
}

export function insertTunnelSession(
  db: DatabaseSync,
  input: {
    id?: string;
    workspaceId: string;
    endpointId: string;
    apiKeyId?: string | null;
    localTargetUrl: string;
    now?: Date;
  },
): TunnelSessionRecord {
  const id = input.id ?? `tun_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
  const nowIso = (input.now ?? new Date()).toISOString();
  db.prepare(
    `INSERT INTO tunnel_sessions (
      id, workspace_id, endpoint_id, api_key_id, local_target_url, status, connected_at, last_heartbeat_at, disconnected_at
    ) VALUES (?, ?, ?, ?, ?, 'connected', ?, ?, NULL)`,
  ).run(
    id,
    input.workspaceId,
    input.endpointId,
    input.apiKeyId ?? null,
    input.localTargetUrl,
    nowIso,
    nowIso,
  );
  const row = db
    .prepare("SELECT * FROM tunnel_sessions WHERE id = ?")
    .get(id) as unknown as TunnelSessionSqlRow;
  return mapTunnelSessionRow(row);
}

export function touchTunnelSessionHeartbeat(
  db: DatabaseSync,
  sessionId: string,
  now?: Date,
): void {
  const nowIso = (now ?? new Date()).toISOString();
  db.prepare(
    "UPDATE tunnel_sessions SET last_heartbeat_at = ? WHERE id = ? AND status = 'connected'",
  ).run(nowIso, sessionId);
}

export function markTunnelSessionDisconnected(
  db: DatabaseSync,
  sessionId: string,
  now?: Date,
): void {
  const nowIso = (now ?? new Date()).toISOString();
  db.prepare(
    `UPDATE tunnel_sessions
     SET status = 'disconnected', disconnected_at = COALESCE(disconnected_at, ?)
     WHERE id = ?`,
  ).run(nowIso, sessionId);
}

export function markAllConnectedTunnelsDisconnected(
  db: DatabaseSync,
  now?: Date,
): void {
  const nowIso = (now ?? new Date()).toISOString();
  db.prepare(
    `UPDATE tunnel_sessions
     SET status = 'disconnected', disconnected_at = COALESCE(disconnected_at, ?)
     WHERE status = 'connected'`,
  ).run(nowIso);
}

export function listActiveTunnelSessionsForWorkspace(
  db: DatabaseSync,
  workspaceId: string,
): TunnelSessionRecord[] {
  const rows = db
    .prepare(
      `SELECT * FROM tunnel_sessions
       WHERE workspace_id = ? AND status = 'connected'
       ORDER BY connected_at DESC, rowid DESC`,
    )
    .all(workspaceId) as unknown as TunnelSessionSqlRow[];
  return rows.map(mapTunnelSessionRow);
}
