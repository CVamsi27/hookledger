import type { DatabaseSync } from "node:sqlite";
import { dispatchWorkspaceAlerts } from "./alerts.ts";
import type { MasterKeyInput } from "./crypto.ts";
import {
  getEndpointById,
  getEndpointProviderApiKey,
  getEndpointSnapshotAuthToken,
  mapDriftScheduleRow,
  type DriftScheduleSqlRow,
} from "./db.ts";
import {
  safeOutboundFetch,
  type DnsLookupFn,
  type EgressMode,
} from "./egress.ts";
import { runDriftAudit } from "./reconciler.ts";
import { fetchProviderSubscriptions } from "./sync/index.ts";
import type {
  AppEntitlementRecord,
  DriftAuditRecord,
  DriftScheduleRecord,
  DriftSourceMode,
  ProviderEntitlement,
} from "../shared/types.ts";

export interface DriftSchedulerOptions {
  db: DatabaseSync;
  fetcher?: typeof fetch;
  egressMode?: EgressMode;
  dnsLookup?: DnsLookupFn;
  masterKey?: MasterKeyInput;
  pollIntervalMs?: number;
  retryBackoffMs?: number[];
  now?: () => Date;
}

export interface DriftScheduleRunResult {
  schedule: DriftScheduleRecord;
  audit: DriftAuditRecord | null;
  alertsSent: number;
  error: string | null;
}

export interface DriftScheduler {
  runScheduleByEndpointId: (
    endpointId: string,
    nowOverride?: Date,
  ) => Promise<DriftScheduleRunResult | null>;
  runDueSchedules: (nowOverride?: Date) => Promise<DriftScheduleRunResult[]>;
  start: () => void;
  stop: () => Promise<void>;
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

export function createDriftScheduler(options: DriftSchedulerOptions): DriftScheduler {
  const {
    db,
    fetcher,
    egressMode,
    dnsLookup,
    masterKey,
    pollIntervalMs = 30_000,
    retryBackoffMs,
  } = options;
  const nowFn = options.now ?? (() => new Date());

  let timer: ReturnType<typeof setInterval> | null = null;
  let running = false;

  async function executeScheduleRow(
    row: DriftScheduleSqlRow,
    runDate: Date,
  ): Promise<DriftScheduleRunResult> {
    const schedule = mapDriftScheduleRow(row);
    const runIso = runDate.toISOString();
    const nextIso = new Date(
      runDate.getTime() + Math.max(5, schedule.intervalMinutes) * 60_000,
    ).toISOString();

    const endpoint = getEndpointById(db, schedule.endpointId);
    if (!endpoint) {
      db.prepare(
        `UPDATE drift_schedules
         SET last_run_at = ?, next_run_at = ?, last_error = ?, updated_at = ?
         WHERE id = ?`,
      ).run(runIso, nextIso, "Endpoint not found", runIso, schedule.id);
      const updated = db
        .prepare("SELECT * FROM drift_schedules WHERE id = ?")
        .get(schedule.id) as unknown as DriftScheduleSqlRow;
      return {
        schedule: mapDriftScheduleRow(updated),
        audit: null,
        alertsSent: 0,
        error: "Endpoint not found",
      };
    }

    try {
      if (!endpoint.snapshotUrl) {
        throw new Error("Endpoint has no snapshotUrl configured for scheduled drift audit");
      }

      const headers: Record<string, string> = { Accept: "application/json" };
      const snapToken = getEndpointSnapshotAuthToken(endpoint, masterKey);
      if (snapToken) {
        headers.Authorization = `Bearer ${snapToken}`;
      }

      const snapResponse = await safeOutboundFetch(
        endpoint.snapshotUrl,
        {
          method: "GET",
          headers,
          signal: AbortSignal.timeout(10_000),
        },
        { fetcher, egressMode, dnsLookup },
      );
      if (!snapResponse.ok) {
        throw new Error(`Snapshot URL returned HTTP ${snapResponse.status}`);
      }

      const appRecords = normalizeSnapshotArray(await snapResponse.json());
      if (!appRecords) {
        throw new Error("Snapshot URL returned an invalid entitlement array");
      }

      let sourceMode: DriftSourceMode = schedule.sourceMode;
      let providerRecords: ProviderEntitlement[] | undefined;

      if (sourceMode === "provider_api" || sourceMode === "hybrid") {
        const providerKey = getEndpointProviderApiKey(endpoint, masterKey);
        if (providerKey) {
          providerRecords = await fetchProviderSubscriptions(endpoint.provider, providerKey, {
            fetcher,
          });
        } else {
          sourceMode = "webhook_ledger";
        }
      }

      const audit = runDriftAudit(db, endpoint.id, appRecords, {
        sourceMode,
        ...(providerRecords ? { providerRecords } : {}),
      });

      db.prepare(
        `UPDATE drift_schedules
         SET last_run_at = ?, next_run_at = ?, last_audit_id = ?, last_error = NULL, updated_at = ?
         WHERE id = ?`,
      ).run(runIso, nextIso, audit.id, runIso, schedule.id);

      const driftedTotal =
        audit.churnRiskCount + audit.revenueLeakCount + audit.planMismatchCount;
      let alertsSent = 0;

      if (driftedTotal > 0) {
        const deliveries = await dispatchWorkspaceAlerts(
          db,
          {
            eventKind: "drift_detected",
            workspaceId: endpoint.workspaceId,
            endpointId: endpoint.id,
            endpointName: endpoint.name,
            provider: endpoint.provider,
            severity: audit.churnRiskCount > 0 ? "critical" : "warning",
            title: `Entitlement Drift Detected (${driftedTotal} customers)`,
            summary: `${endpoint.name} (${audit.sourceMode}): ${audit.churnRiskCount} churn risk(s), ${audit.revenueLeakCount} revenue leak(s), ${audit.planMismatchCount} plan mismatch(es) out of ${audit.totalChecked} checked.`,
            details: {
              Audit: audit.id,
              Mode: audit.sourceMode,
              "Churn Risks": audit.churnRiskCount,
              "Revenue Leaks": audit.revenueLeakCount,
              "Plan Mismatches": audit.planMismatchCount,
            },
          },
          {
            fetcher,
            egressMode,
            dnsLookup,
            masterKey,
            retryBackoffMs,
          },
        );
        alertsSent = deliveries.filter((d) => d.status === "sent").length;
      }

      const updatedRow = db
        .prepare("SELECT * FROM drift_schedules WHERE id = ?")
        .get(schedule.id) as unknown as DriftScheduleSqlRow;

      return {
        schedule: mapDriftScheduleRow(updatedRow),
        audit,
        alertsSent,
        error: null,
      };
    } catch (err) {
      const errorMsg = err instanceof Error ? err.message : String(err);
      db.prepare(
        `UPDATE drift_schedules
         SET last_run_at = ?, next_run_at = ?, last_error = ?, updated_at = ?
         WHERE id = ?`,
      ).run(runIso, nextIso, errorMsg, runIso, schedule.id);
      const updatedRow = db
        .prepare("SELECT * FROM drift_schedules WHERE id = ?")
        .get(schedule.id) as unknown as DriftScheduleSqlRow;
      return {
        schedule: mapDriftScheduleRow(updatedRow),
        audit: null,
        alertsSent: 0,
        error: errorMsg,
      };
    }
  }

  return {
    async runScheduleByEndpointId(
      endpointId: string,
      nowOverride?: Date,
    ): Promise<DriftScheduleRunResult | null> {
      const row = db
        .prepare("SELECT * FROM drift_schedules WHERE endpoint_id = ?")
        .get(endpointId) as unknown as DriftScheduleSqlRow | undefined;
      if (!row) {
        return null;
      }
      return executeScheduleRow(row, nowOverride ?? nowFn());
    },

    async runDueSchedules(nowOverride?: Date): Promise<DriftScheduleRunResult[]> {
      if (running) {
        return [];
      }
      running = true;
      try {
        const currentDate = nowOverride ?? nowFn();
        const dueRows = db
          .prepare(
            `SELECT * FROM drift_schedules
             WHERE enabled = 1 AND next_run_at <= ?
             ORDER BY next_run_at ASC, rowid ASC`,
          )
          .all(currentDate.toISOString()) as unknown as DriftScheduleSqlRow[];

        const results: DriftScheduleRunResult[] = [];
        for (const row of dueRows) {
          results.push(await executeScheduleRow(row, currentDate));
        }
        return results;
      } finally {
        running = false;
      }
    },

    start(): void {
      if (timer) return;
      timer = setInterval(() => {
        void this.runDueSchedules().catch(() => undefined);
      }, pollIntervalMs);
      timer.unref?.();
    },

    async stop(): Promise<void> {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}
