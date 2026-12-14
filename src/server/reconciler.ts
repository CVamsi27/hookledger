import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type {
  AppEntitlementRecord,
  DriftAuditRecord,
  DriftItemRecord,
  DriftKind,
  DriftSourceMode,
  ProviderEntitlement,
} from "../shared/types.ts";

interface EventEntitlementRow {
  id: string;
  customer_id: string;
  customer_email: string | null;
  plan_id: string | null;
  billing_status: string | null;
}

interface EventTimestampRow {
  id: string;
  ts: string;
}

export interface ComputedDriftItem {
  customerId: string;
  customerEmail: string | null;
  providerPlan: string | null;
  providerStatus: string | null;
  appPlan: string | null;
  appStatus: string | null;
  driftKind: DriftKind;
  latestEventId: string | null;
}

export interface ComputedDriftResult {
  totalChecked: number;
  syncedCount: number;
  churnRiskCount: number;
  revenueLeakCount: number;
  planMismatchCount: number;
  items: ComputedDriftItem[];
}

export type PlanAliasMap = Record<string, string> | Map<string, string>;

export interface ComputeDriftOptions {
  includeUnmatchedActiveAppRecords?: boolean;
  planAliases?: PlanAliasMap;
}

export interface RunDriftAuditOptions {
  sourceMode?: DriftSourceMode;
  providerRecords?: ProviderEntitlement[];
  planAliases?: PlanAliasMap;
}

export type EventTimestampLookup = Map<string, string> | Record<string, string>;

const ACTIVE_STATUSES = new Set(["active", "trialing"]);
const CHURNED_STATUSES = new Set([
  "canceled",
  "cancelled",
  "past_due",
  "unpaid",
  "incomplete_expired",
  "expired",
]);

function normalizePlan(planId: string | null | undefined): string | null {
  if (!planId) {
    return null;
  }
  const trimmed = planId.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizePlanAliases(planAliases?: PlanAliasMap): Map<string, string> {
  const normalized = new Map<string, string>();
  if (!planAliases) {
    return normalized;
  }
  const entries =
    planAliases instanceof Map ? planAliases.entries() : Object.entries(planAliases);
  for (const [rawKey, rawValue] of entries) {
    const key = rawKey.trim();
    const value = rawValue.trim();
    if (key.length > 0 && value.length > 0) {
      normalized.set(key, value);
    }
  }
  return normalized;
}

function resolvePlanAlias(
  planId: string | null,
  aliases: Map<string, string>,
): string | null {
  if (planId === null) {
    return null;
  }
  return aliases.get(planId) ?? planId;
}

function isFreePlan(planId: string | null): boolean {
  return !planId || planId.toLowerCase() === "free";
}

function isProviderPaidActive(
  record: ProviderEntitlement,
  resolvedPlan?: string | null,
): boolean {
  const status = record.billingStatus.toLowerCase();
  const plan = resolvedPlan !== undefined ? resolvedPlan : normalizePlan(record.planId);
  return ACTIVE_STATUSES.has(status) && !isFreePlan(plan);
}

function isProviderChurned(record: ProviderEntitlement): boolean {
  return CHURNED_STATUSES.has(record.billingStatus.toLowerCase());
}

function isAppPaidActive(record: AppEntitlementRecord | undefined): boolean {
  if (!record) {
    return false;
  }
  const status = record.status.trim().toLowerCase();
  const plan = normalizePlan(record.planId);
  return ACTIVE_STATUSES.has(status) && !isFreePlan(plan);
}

function lookupTimestampIso(
  record: ProviderEntitlement,
  eventTimestampById?: EventTimestampLookup,
): string | null {
  if (record.providerUpdatedAt) {
    return record.providerUpdatedAt;
  }
  if (!record.latestEventId || !eventTimestampById) {
    return null;
  }
  if (eventTimestampById instanceof Map) {
    return eventTimestampById.get(record.latestEventId) ?? null;
  }
  const value = eventTimestampById[record.latestEventId];
  return typeof value === "string" ? value : null;
}

function parseTimestampMs(iso: string | null | undefined): number | null {
  if (!iso) {
    return null;
  }
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

export function deriveProviderEntitlements(
  db: DatabaseSync,
  endpointId: string,
): ProviderEntitlement[] {
  const rows = db
    .prepare(
      `SELECT id, customer_id, customer_email, plan_id, billing_status
       FROM webhook_events
       WHERE endpoint_id = ?
         AND signature_valid = 1
         AND is_duplicate = 0
         AND customer_id IS NOT NULL
       ORDER BY COALESCE(provider_created_at, created_at) ASC, created_at ASC, rowid ASC`,
    )
    .all(endpointId) as unknown as EventEntitlementRow[];

  const byCustomer = new Map<string, ProviderEntitlement>();

  for (const row of rows) {
    const previous = byCustomer.get(row.customer_id);
    const status = row.billing_status ?? previous?.billingStatus ?? "unknown";
    byCustomer.set(row.customer_id, {
      customerId: row.customer_id,
      customerEmail: row.customer_email ?? previous?.customerEmail ?? null,
      planId: row.plan_id ?? previous?.planId ?? null,
      billingStatus: status,
      latestEventId: row.id,
    });
  }

  return Array.from(byCustomer.values());
}

export function getLedgerEventTimestampMap(
  db: DatabaseSync,
  endpointId: string,
): Map<string, string> {
  const rows = db
    .prepare(
      `SELECT id, COALESCE(provider_created_at, created_at) AS ts
       FROM webhook_events
       WHERE endpoint_id = ?
         AND signature_valid = 1
         AND is_duplicate = 0`,
    )
    .all(endpointId) as unknown as EventTimestampRow[];

  const map = new Map<string, string>();
  for (const row of rows) {
    map.set(row.id, row.ts);
  }
  return map;
}

function indexByCustomer(
  records: ProviderEntitlement[],
  eventTimestampById?: EventTimestampLookup,
): Map<string, ProviderEntitlement> {
  const map = new Map<string, ProviderEntitlement>();
  for (const record of records) {
    const existing = map.get(record.customerId);
    if (!existing) {
      map.set(record.customerId, record);
      continue;
    }

    const existingTs = parseTimestampMs(lookupTimestampIso(existing, eventTimestampById));
    const candidateTs = parseTimestampMs(lookupTimestampIso(record, eventTimestampById));

    const shouldReplace =
      (candidateTs !== null && existingTs !== null && candidateTs >= existingTs) ||
      (candidateTs !== null && existingTs === null) ||
      (candidateTs === null && existingTs === null);

    if (shouldReplace) {
      map.set(record.customerId, {
        ...record,
        customerEmail: record.customerEmail ?? existing.customerEmail,
      });
    }
  }
  return map;
}

export function mergeProviderApiAndLedger(
  apiRecords: ProviderEntitlement[],
  ledgerRecords: ProviderEntitlement[],
  eventTimestampById?: EventTimestampLookup,
): ProviderEntitlement[] {
  const apiByCustomer = indexByCustomer(apiRecords);
  const ledgerByCustomer = indexByCustomer(ledgerRecords, eventTimestampById);
  const allCustomerIds = new Set<string>([
    ...apiByCustomer.keys(),
    ...ledgerByCustomer.keys(),
  ]);

  const merged: ProviderEntitlement[] = [];

  for (const customerId of allCustomerIds) {
    const apiRec = apiByCustomer.get(customerId);
    const ledgerRec = ledgerByCustomer.get(customerId);

    if (apiRec && !ledgerRec) {
      merged.push({
        customerId: apiRec.customerId,
        customerEmail: apiRec.customerEmail ?? null,
        planId: apiRec.planId ?? null,
        billingStatus: apiRec.billingStatus,
        latestEventId: apiRec.latestEventId ?? null,
        providerUpdatedAt: apiRec.providerUpdatedAt ?? null,
      });
      continue;
    }

    if (!apiRec && ledgerRec) {
      const ledgerIso = lookupTimestampIso(ledgerRec, eventTimestampById);
      merged.push({
        customerId: ledgerRec.customerId,
        customerEmail: ledgerRec.customerEmail ?? null,
        planId: ledgerRec.planId ?? null,
        billingStatus: ledgerRec.billingStatus,
        latestEventId: ledgerRec.latestEventId ?? null,
        providerUpdatedAt: ledgerIso ?? ledgerRec.providerUpdatedAt ?? null,
      });
      continue;
    }

    if (!apiRec || !ledgerRec) {
      continue;
    }

    const apiIso = apiRec.providerUpdatedAt ?? null;
    const ledgerIso = lookupTimestampIso(ledgerRec, eventTimestampById);
    const apiTs = parseTimestampMs(apiIso);
    const ledgerTs = parseTimestampMs(ledgerIso);

    const ledgerIsStrictlyNewer =
      ledgerTs !== null && apiTs !== null && ledgerTs > apiTs;

    if (ledgerIsStrictlyNewer) {
      merged.push({
        customerId,
        customerEmail: ledgerRec.customerEmail ?? apiRec.customerEmail ?? null,
        planId: ledgerRec.planId ?? apiRec.planId ?? null,
        billingStatus: ledgerRec.billingStatus,
        latestEventId: ledgerRec.latestEventId ?? apiRec.latestEventId ?? null,
        providerUpdatedAt: ledgerIso ?? new Date(ledgerTs).toISOString(),
      });
    } else {
      merged.push({
        customerId,
        customerEmail: apiRec.customerEmail ?? ledgerRec.customerEmail ?? null,
        planId: apiRec.planId ?? null,
        billingStatus: apiRec.billingStatus,
        latestEventId: ledgerRec.latestEventId ?? apiRec.latestEventId ?? null,
        providerUpdatedAt: apiIso ?? ledgerIso ?? null,
      });
    }
  }

  return merged;
}

export function computeEntitlementDrift(
  providerRecords: ProviderEntitlement[],
  appRecords: AppEntitlementRecord[],
  options?: ComputeDriftOptions,
): ComputedDriftResult {
  const aliases = normalizePlanAliases(options?.planAliases);
  const appByCustomerId = new Map<string, AppEntitlementRecord>();
  for (const appRecord of appRecords) {
    appByCustomerId.set(appRecord.customerId, appRecord);
  }

  const seenCustomerIds = new Set<string>();
  const items: ComputedDriftItem[] = [];
  let syncedCount = 0;
  let churnRiskCount = 0;
  let revenueLeakCount = 0;
  let planMismatchCount = 0;

  for (const provider of providerRecords) {
    seenCustomerIds.add(provider.customerId);
    const app = appByCustomerId.get(provider.customerId);
    const providerPlan = normalizePlan(provider.planId);
    const effectiveProviderPlan = resolvePlanAlias(providerPlan, aliases);
    const providerStatus = provider.billingStatus.toLowerCase();
    const appPlan = normalizePlan(app?.planId);
    const appStatus = app ? app.status.trim().toLowerCase() : null;

    let driftKind: DriftKind = "synced";

    if (isProviderPaidActive(provider, effectiveProviderPlan)) {
      if (!isAppPaidActive(app)) {
        driftKind = "paid_missing_access";
      } else if (
        effectiveProviderPlan &&
        appPlan &&
        effectiveProviderPlan !== appPlan
      ) {
        driftKind = "plan_mismatch";
      } else {
        driftKind = "synced";
      }
    } else if (isProviderChurned(provider)) {
      if (isAppPaidActive(app)) {
        driftKind = "canceled_retains_access";
      } else {
        driftKind = "synced";
      }
    } else {
      driftKind = "synced";
    }

    switch (driftKind) {
      case "synced":
        syncedCount += 1;
        break;
      case "paid_missing_access":
        churnRiskCount += 1;
        break;
      case "canceled_retains_access":
        revenueLeakCount += 1;
        break;
      case "plan_mismatch":
        planMismatchCount += 1;
        break;
    }

    items.push({
      customerId: provider.customerId,
      customerEmail: provider.customerEmail ?? app?.customerEmail ?? null,
      providerPlan,
      providerStatus,
      appPlan,
      appStatus,
      driftKind,
      latestEventId: provider.latestEventId ?? null,
    });
  }

  if (options?.includeUnmatchedActiveAppRecords) {
    for (const app of appRecords) {
      if (seenCustomerIds.has(app.customerId) || !isAppPaidActive(app)) {
        continue;
      }
      revenueLeakCount += 1;
      items.push({
        customerId: app.customerId,
        customerEmail: app.customerEmail ?? null,
        providerPlan: null,
        providerStatus: "missing",
        appPlan: normalizePlan(app.planId),
        appStatus: app.status.trim().toLowerCase(),
        driftKind: "canceled_retains_access",
        latestEventId: null,
      });
    }
  }

  return {
    totalChecked: items.length,
    syncedCount,
    churnRiskCount,
    revenueLeakCount,
    planMismatchCount,
    items,
  };
}

export function runDriftAudit(
  db: DatabaseSync,
  endpointId: string,
  appRecords: AppEntitlementRecord[],
  options?: RunDriftAuditOptions,
): DriftAuditRecord {
  const sourceMode: DriftSourceMode = options?.sourceMode ?? "webhook_ledger";

  let providerRecords: ProviderEntitlement[];
  if (sourceMode === "provider_api") {
    providerRecords = options?.providerRecords ?? [];
  } else if (sourceMode === "hybrid") {
    const ledgerRecords = deriveProviderEntitlements(db, endpointId);
    const apiRecords = options?.providerRecords ?? [];
    const timestamps = getLedgerEventTimestampMap(db, endpointId);
    providerRecords = mergeProviderApiAndLedger(apiRecords, ledgerRecords, timestamps);
  } else {
    providerRecords = options?.providerRecords ?? deriveProviderEntitlements(db, endpointId);
  }

  const computed = computeEntitlementDrift(providerRecords, appRecords, {
    includeUnmatchedActiveAppRecords: sourceMode !== "webhook_ledger",
    planAliases: options?.planAliases,
  });

  const auditId = `aud_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const createdAt = new Date().toISOString();

  db.exec("BEGIN");
  try {
    db.prepare(
      `INSERT INTO drift_audits (
        id, endpoint_id, source_mode, total_checked, synced_count, churn_risk_count, revenue_leak_count, plan_mismatch_count, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      auditId,
      endpointId,
      sourceMode,
      computed.totalChecked,
      computed.syncedCount,
      computed.churnRiskCount,
      computed.revenueLeakCount,
      computed.planMismatchCount,
      createdAt,
    );

    const itemStmt = db.prepare(
      `INSERT INTO drift_items (
        id, audit_id, customer_email, customer_id, provider_plan, provider_status, app_plan, app_status, drift_kind, latest_event_id, healed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    const savedItems: DriftItemRecord[] = computed.items.map((item) => {
      const itemId = `dit_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      itemStmt.run(
        itemId,
        auditId,
        item.customerEmail,
        item.customerId,
        item.providerPlan,
        item.providerStatus,
        item.appPlan,
        item.appStatus,
        item.driftKind,
        item.latestEventId,
        null,
      );
      return {
        id: itemId,
        auditId,
        customerEmail: item.customerEmail,
        customerId: item.customerId,
        providerPlan: item.providerPlan,
        providerStatus: item.providerStatus,
        appPlan: item.appPlan,
        appStatus: item.appStatus,
        driftKind: item.driftKind,
        latestEventId: item.latestEventId,
        healedAt: null,
      };
    });

    db.exec("COMMIT");

    return {
      id: auditId,
      endpointId,
      sourceMode,
      totalChecked: computed.totalChecked,
      syncedCount: computed.syncedCount,
      churnRiskCount: computed.churnRiskCount,
      revenueLeakCount: computed.revenueLeakCount,
      planMismatchCount: computed.planMismatchCount,
      createdAt,
      items: savedItems,
    };
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
}
