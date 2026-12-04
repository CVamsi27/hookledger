export const PROVIDERS = [
  "stripe",
  "razorpay",
  "lemonsqueezy",
  "paddle",
  "generic",
] as const;

export type Provider = (typeof PROVIDERS)[number];

export const DELIVERY_STATUSES = [
  "pending",
  "queued",
  "delivered",
  "failed",
  "dead_letter",
  "rejected_signature",
  "duplicate",
] as const;

export type DeliveryStatus = (typeof DELIVERY_STATUSES)[number];

export const CIRCUIT_STATES = ["closed", "open", "half_open"] as const;

export type CircuitState = (typeof CIRCUIT_STATES)[number];

export type DeliveryJobStatus =
  | "queued"
  | "processing"
  | "succeeded"
  | "failed_retrying"
  | "dead_letter";

export const DRIFT_KINDS = [
  "synced",
  "paid_missing_access",
  "canceled_retains_access",
  "plan_mismatch",
] as const;

export type DriftKind = (typeof DRIFT_KINDS)[number];

export const WORKSPACE_ROLES = ["readonly", "member", "owner"] as const;

export type WorkspaceRole = (typeof WORKSPACE_ROLES)[number];

export const DELIVERY_CHANNELS = ["http", "ws_tunnel"] as const;

export type DeliveryChannel = (typeof DELIVERY_CHANNELS)[number];

export const ALERT_CHANNEL_KINDS = ["slack", "discord", "webhook", "email"] as const;

export type AlertChannelKind = (typeof ALERT_CHANNEL_KINDS)[number];

export type AlertEventKind = "drift_detected" | "dead_letter" | "test";

export const DRIFT_SOURCE_MODES = [
  "webhook_ledger",
  "provider_api",
  "hybrid",
] as const;

export type DriftSourceMode = (typeof DRIFT_SOURCE_MODES)[number];

export interface AuthUser {
  id: string;
  email: string;
  name: string | null;
}

export interface AuthWorkspace {
  id: string;
  name: string;
  slug: string;
  role: WorkspaceRole;
}

export interface AuthMeResponse {
  authenticated: boolean;
  authMode: "required" | "none";
  authMethod: "session" | "api_key" | "local_oss" | null;
  user: AuthUser | null;
  workspace: AuthWorkspace | null;
}

export interface ApiKeyPublicView {
  id: string;
  workspaceId: string;
  name: string;
  keyPrefix: string;
  role: WorkspaceRole;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface AuditLogRecord {
  id: string;
  workspaceId: string;
  actorType: "user" | "api_key" | "system";
  actorId: string | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface EndpointRecord {
  id: string;
  workspaceId: string;
  name: string;
  provider: Provider;
  ingestKey: string;
  signingSecret: string;
  signingSecretEnc: string | null;
  secondarySigningSecretEnc: string | null;
  secretRotationExpiresAt: string | null;
  secretLast4: string | null;
  providerApiKeyEnc: string | null;
  providerApiKeyLast4: string | null;
  targetUrl: string;
  snapshotUrl: string | null;
  snapshotAuthToken: string | null;
  snapshotAuthTokenEnc: string | null;
  circuitState: CircuitState;
  consecutiveFailures: number;
  circuitOpenedAt: string | null;
  createdAt: string;
}

export interface EndpointPublicView {
  id: string;
  workspaceId: string;
  name: string;
  provider: Provider;
  ingestKey: string;
  signingSecretMasked: string;
  hasSecondarySecret: boolean;
  secretRotationExpiresAt: string | null;
  hasProviderApiKey: boolean;
  providerApiKeyMasked: string | null;
  targetUrl: string;
  snapshotUrl: string | null;
  hasSnapshotAuthToken: boolean;
  circuitState: CircuitState;
  consecutiveFailures: number;
  circuitOpenedAt: string | null;
  createdAt: string;
}

export interface WebhookEventRecord {
  id: string;
  endpointId: string;
  provider: Provider;
  providerEventId: string | null;
  providerCreatedAt: string | null;
  eventType: string;
  signatureValid: boolean;
  isDuplicate: boolean;
  customerEmail: string | null;
  customerId: string | null;
  subscriptionId: string | null;
  planId: string | null;
  billingStatus: string | null;
  amountCents: number | null;
  currency: string | null;
  headers: Record<string, string>;
  rawBody: string;
  deliveryStatus: DeliveryStatus;
  createdAt: string;
}

export interface DeliveryJobRecord {
  id: string;
  eventId: string;
  endpointId: string;
  status: DeliveryJobStatus;
  attemptCount: number;
  maxAttempts: number;
  nextRunAt: string;
  lockedBy: string | null;
  lockedAt: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DeliveryAttemptRecord {
  id: string;
  eventId: string;
  deliveryChannel: DeliveryChannel;
  targetUrl: string;
  triggerSource: string;
  httpStatus: number | null;
  ok: boolean;
  latencyMs: number;
  responseBody: string | null;
  errorMessage: string | null;
  createdAt: string;
}

export interface AlertChannelPublicView {
  id: string;
  workspaceId: string;
  kind: AlertChannelKind;
  label: string;
  targetMasked: string;
  hasSigningSecret: boolean;
  enabled: boolean;
  notifyOnDrift: boolean;
  notifyOnDlq: boolean;
  createdAt: string;
}

export interface AlertDeliveryRecord {
  id: string;
  workspaceId: string;
  channelId: string;
  endpointId: string | null;
  eventKind: AlertEventKind;
  status: "sent" | "failed";
  httpStatus: number | null;
  errorMessage: string | null;
  createdAt: string;
}

export interface TunnelSessionRecord {
  id: string;
  workspaceId: string;
  endpointId: string;
  localTargetUrl: string;
  status: "connected" | "disconnected";
  connectedAt: string;
  lastHeartbeatAt: string;
  disconnectedAt: string | null;
}

export interface DriftScheduleRecord {
  id: string;
  workspaceId: string;
  endpointId: string;
  enabled: boolean;
  intervalMinutes: number;
  sourceMode: DriftSourceMode;
  lastRunAt: string | null;
  nextRunAt: string;
  lastAuditId: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface BulkReplayResult {
  matchedCount: number;
  enqueuedCount: number;
  skippedCount: number;
  eventIds: string[];
}

export interface RetentionPurgeResult {
  retentionDays: number;
  cutoffIso: string;
  deletedEvents: number;
  deletedAlertDeliveries: number;
  deletedTunnelSessions: number;
}

export interface DriftItemRecord {
  id: string;
  auditId: string;
  customerEmail: string | null;
  customerId: string;
  providerPlan: string | null;
  providerStatus: string | null;
  appPlan: string | null;
  appStatus: string | null;
  driftKind: DriftKind;
  latestEventId: string | null;
  healedAt: string | null;
}

export interface DriftAuditRecord {
  id: string;
  endpointId: string;
  sourceMode: DriftSourceMode;
  totalChecked: number;
  syncedCount: number;
  churnRiskCount: number;
  revenueLeakCount: number;
  planMismatchCount: number;
  createdAt: string;
  items: DriftItemRecord[];
}

export interface AppEntitlementRecord {
  customerId: string;
  customerEmail?: string | null;
  planId: string | null;
  status: string;
}

export interface ProviderEntitlement {
  customerId: string;
  customerEmail: string | null;
  planId: string | null;
  billingStatus: string;
  latestEventId: string | null;
  providerUpdatedAt?: string | null;
}

export interface NormalizedBillingEvent {
  providerEventId: string | null;
  providerCreatedAt: string | null;
  eventType: string;
  customerEmail: string | null;
  customerId: string | null;
  subscriptionId: string | null;
  planId: string | null;
  billingStatus: string | null;
  amountCents: number | null;
  currency: string | null;
}
