import type { ProviderEntitlement } from "../../shared/types.ts";

export interface SyncClientOptions {
  fetcher?: typeof fetch;
  maxPages?: number;
}

export class ProviderApiError extends Error {
  readonly statusCode: number | null;
  readonly provider: string;

  constructor(message: string, provider: string, statusCode: number | null = null) {
    super(message);
    this.name = "ProviderApiError";
    this.provider = provider;
    this.statusCode = statusCode;
  }
}

export class UnsupportedProviderSyncError extends Error {
  readonly provider: string;

  constructor(provider: string) {
    super(
      `Direct provider API sync is not supported for "${provider}". Supply an inline providerSnapshot instead.`,
    );
    this.name = "UnsupportedProviderSyncError";
    this.provider = provider;
  }
}

export type JsonRecord = Record<string, unknown>;

export function asRecord(value: unknown): JsonRecord {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as JsonRecord;
  }
  return {};
}

export function asString(value: unknown): string | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return String(value);
  }
  return null;
}

export function firstArrayItem(value: unknown): JsonRecord {
  if (Array.isArray(value) && value.length > 0) {
    return asRecord(value[0]);
  }
  return {};
}

export function toIsoTimestamp(value: unknown): string | null {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    const ms = value > 1e12 ? value : value * 1000;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) {
      return null;
    }
    if (/^\d+(\.\d+)?$/.test(trimmed)) {
      const numeric = Number(trimmed);
      if (Number.isFinite(numeric) && numeric > 0) {
        const ms = numeric > 1e12 ? numeric : numeric * 1000;
        const d = new Date(ms);
        return Number.isNaN(d.getTime()) ? null : d.toISOString();
      }
      return null;
    }
    const d = new Date(trimmed);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  return null;
}

export function normalizeApiBillingStatus(rawStatus: string | null): string {
  const lower = rawStatus?.trim().toLowerCase() ?? "";
  if (!lower) {
    return "unknown";
  }
  if (lower === "cancelled" || lower === "expired") {
    return "canceled";
  }
  if (lower === "on_trial") {
    return "trialing";
  }
  if (lower === "halted" || lower === "pending") {
    return "past_due";
  }
  return lower;
}

export function resolveMaxPages(maxPages?: number): number {
  if (maxPages === undefined || !Number.isFinite(maxPages)) {
    return 25;
  }
  return Math.max(1, Math.floor(maxPages));
}

export async function fetchProviderJson(
  provider: string,
  url: string,
  headers: Record<string, string>,
  fetcher: typeof fetch,
): Promise<JsonRecord> {
  const response = await fetcher(url, {
    method: "GET",
    headers,
    signal: AbortSignal.timeout(15_000),
  });

  if (!response.ok) {
    let detail = "";
    try {
      const text = await response.text();
      detail = text.slice(0, 300);
    } catch {
      detail = "";
    }
    throw new ProviderApiError(
      `${provider} API returned HTTP ${response.status}${detail ? `: ${detail}` : ""}`,
      provider,
      response.status,
    );
  }

  const parsed = (await response.json()) as unknown;
  return asRecord(parsed);
}

const ACTIVE_STATUS_SET = new Set(["active", "trialing"]);

export function upsertCustomerEntitlement(
  byCustomer: Map<string, ProviderEntitlement>,
  candidate: ProviderEntitlement,
): void {
  const existing = byCustomer.get(candidate.customerId);
  if (!existing) {
    byCustomer.set(candidate.customerId, candidate);
    return;
  }

  const existingTs = existing.providerUpdatedAt ? Date.parse(existing.providerUpdatedAt) : Number.NaN;
  const candidateTs = candidate.providerUpdatedAt ? Date.parse(candidate.providerUpdatedAt) : Number.NaN;

  let chooseCandidate = false;
  if (!Number.isNaN(candidateTs) && !Number.isNaN(existingTs)) {
    if (candidateTs > existingTs) {
      chooseCandidate = true;
    } else if (candidateTs === existingTs) {
      chooseCandidate =
        ACTIVE_STATUS_SET.has(candidate.billingStatus) &&
        !ACTIVE_STATUS_SET.has(existing.billingStatus);
    }
  } else if (!Number.isNaN(candidateTs) && Number.isNaN(existingTs)) {
    chooseCandidate = true;
  } else if (Number.isNaN(candidateTs) && Number.isNaN(existingTs)) {
    chooseCandidate =
      ACTIVE_STATUS_SET.has(candidate.billingStatus) ||
      !ACTIVE_STATUS_SET.has(existing.billingStatus);
  }

  if (chooseCandidate) {
    byCustomer.set(candidate.customerId, {
      ...candidate,
      customerEmail: candidate.customerEmail ?? existing.customerEmail,
    });
  } else if (!existing.customerEmail && candidate.customerEmail) {
    byCustomer.set(candidate.customerId, {
      ...existing,
      customerEmail: candidate.customerEmail,
    });
  }
}
