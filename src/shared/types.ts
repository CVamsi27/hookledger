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
  "delivered",
  "failed",
  "rejected_signature",
  "duplicate",
] as const;

export type DeliveryStatus = (typeof DELIVERY_STATUSES)[number];

export const DRIFT_KINDS = [
  "synced",
  "paid_missing_access",
  "canceled_retains_access",
  "plan_mismatch",
] as const;

export type DriftKind = (typeof DRIFT_KINDS)[number];

export interface EndpointRecord {
  id: string;
  name: string;
  provider: Provider;
  ingestKey: string;
  signingSecret: string;
  targetUrl: string;
  snapshotUrl: string | null;
  snapshotAuthToken: string | null;
  createdAt: string;
}

export interface WebhookEventRecord {
  id: string;
  endpointId: string;
  provider: Provider;
  providerEventId: string | null;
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

export interface DeliveryAttemptRecord {
  id: string;
  eventId: string;
  targetUrl: string;
  triggerSource: string;
  httpStatus: number | null;
  ok: boolean;
  latencyMs: number;
  responseBody: string | null;
  errorMessage: string | null;
  createdAt: string;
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
  latestEventId: string;
}

export interface NormalizedBillingEvent {
  providerEventId: string | null;
  eventType: string;
  customerEmail: string | null;
  customerId: string | null;
  subscriptionId: string | null;
  planId: string | null;
  billingStatus: string | null;
  amountCents: number | null;
  currency: string | null;
}
