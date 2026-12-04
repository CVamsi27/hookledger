import type { DatabaseSync } from "node:sqlite";
import type { RetentionPurgeResult } from "../shared/types.ts";

export const DEFAULT_RETENTION_DAYS = 30;

export interface RetentionPurgeOptions {
  workspaceId?: string;
  retentionDays?: number;
  now?: Date;
}

export function resolveRetentionDays(override?: number): number {
  if (override !== undefined) {
    if (!Number.isInteger(override) || override < 1 || override > 3650) {
      throw new Error("retentionDays must be an integer between 1 and 3650");
    }
    return override;
  }

  const rawEnv = process.env.HOOKLEDGER_RETENTION_DAYS?.trim();
  if (rawEnv) {
    const parsed = Number.parseInt(rawEnv, 10);
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 3650) {
      return parsed;
    }
  }
  return DEFAULT_RETENTION_DAYS;
}

export function runRetentionPurge(
  db: DatabaseSync,
  options?: RetentionPurgeOptions,
): RetentionPurgeResult {
  const retentionDays = resolveRetentionDays(options?.retentionDays);
  const nowMs = (options?.now ?? new Date()).getTime();
  const cutoffIso = new Date(nowMs - retentionDays * 86_400_000).toISOString();
  const workspaceId = options?.workspaceId?.trim();

  let deletedEvents = 0;
  let deletedAlertDeliveries = 0;
  let deletedTunnelSessions = 0;

  db.exec("BEGIN IMMEDIATE");
  try {
    if (workspaceId) {
      const evRes = db
        .prepare(
          `DELETE FROM webhook_events
           WHERE created_at < ?
             AND endpoint_id IN (SELECT id FROM endpoints WHERE workspace_id = ?)`,
        )
        .run(cutoffIso, workspaceId);
      deletedEvents = Number(evRes.changes ?? 0);

      const adRes = db
        .prepare(
          "DELETE FROM alert_deliveries WHERE created_at < ? AND workspace_id = ?",
        )
        .run(cutoffIso, workspaceId);
      deletedAlertDeliveries = Number(adRes.changes ?? 0);

      const tunRes = db
        .prepare(
          `DELETE FROM tunnel_sessions
           WHERE status = 'disconnected'
             AND COALESCE(disconnected_at, last_heartbeat_at) < ?
             AND workspace_id = ?`,
        )
        .run(cutoffIso, workspaceId);
      deletedTunnelSessions = Number(tunRes.changes ?? 0);
    } else {
      const evRes = db
        .prepare("DELETE FROM webhook_events WHERE created_at < ?")
        .run(cutoffIso);
      deletedEvents = Number(evRes.changes ?? 0);

      const adRes = db
        .prepare("DELETE FROM alert_deliveries WHERE created_at < ?")
        .run(cutoffIso);
      deletedAlertDeliveries = Number(adRes.changes ?? 0);

      const tunRes = db
        .prepare(
          `DELETE FROM tunnel_sessions
           WHERE status = 'disconnected'
             AND COALESCE(disconnected_at, last_heartbeat_at) < ?`,
        )
        .run(cutoffIso);
      deletedTunnelSessions = Number(tunRes.changes ?? 0);
    }

    db.exec("COMMIT");
  } catch (err) {
    try {
      db.exec("ROLLBACK");
    } catch {
      // Ignore rollback errors.
    }
    throw err;
  }

  return {
    retentionDays,
    cutoffIso,
    deletedEvents,
    deletedAlertDeliveries,
    deletedTunnelSessions,
  };
}
