import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type {
  AppEntitlementRecord,
  DriftAuditRecord,
  DriftItemRecord,
  DriftKind,
  ProviderEntitlement,
} from "../shared/types.ts";

interface EventEntitlementRow {
  id: string;
  customer_id: string;
  customer_email: string | null;
  plan_id: string | null;
  billing_status: string | null;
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

function isFreePlan(planId: string | null): boolean {
  return !planId || planId.toLowerCase() === "free";
}

function isProviderPaidActive(record: ProviderEntitlement): boolean {
  const status = record.billingStatus.toLowerCase();
  const plan = normalizePlan(record.planId);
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
       ORDER BY created_at ASC, rowid ASC`,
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

export function computeEntitlementDrift(
  providerRecords: ProviderEntitlement[],
  appRecords: AppEntitlementRecord[],
): ComputedDriftResult {
  const appByCustomerId = new Map<string, AppEntitlementRecord>();
  for (const appRecord of appRecords) {
    appByCustomerId.set(appRecord.customerId, appRecord);
  }

  const items: ComputedDriftItem[] = [];
  let syncedCount = 0;
  let churnRiskCount = 0;
  let revenueLeakCount = 0;
  let planMismatchCount = 0;

  for (const provider of providerRecords) {
    const app = appByCustomerId.get(provider.customerId);
    const providerPlan = normalizePlan(provider.planId);
    const providerStatus = provider.billingStatus.toLowerCase();
    const appPlan = normalizePlan(app?.planId);
    const appStatus = app ? app.status.trim().toLowerCase() : null;

    let driftKind: DriftKind = "synced";

    if (isProviderPaidActive(provider)) {
      if (!isAppPaidActive(app)) {
        driftKind = "paid_missing_access";
      } else if (providerPlan && appPlan && providerPlan !== appPlan) {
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
      latestEventId: provider.latestEventId,
    });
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
): DriftAuditRecord {
  const providerRecords = deriveProviderEntitlements(db, endpointId);
  const computed = computeEntitlementDrift(providerRecords, appRecords);

  const auditId = `aud_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const createdAt = new Date().toISOString();

  db.exec("BEGIN");
  try {
    db.prepare(
      `INSERT INTO drift_audits (
        id, endpoint_id, total_checked, synced_count, churn_risk_count, revenue_leak_count, plan_mismatch_count, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      auditId,
      endpointId,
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
