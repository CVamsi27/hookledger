import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import {
  getEventById,
  mapDeliveryJobRow,
  mapEndpointRow,
} from "./db.ts";
import type { DeliveryJobSqlRow, EndpointSqlRow } from "./db.ts";
import type { DnsLookupFn, EgressMode } from "./egress.ts";
import { forwardEvent } from "./forwarder.ts";

export const DEFAULT_BACKOFF_SCHEDULE_MS = [
  15_000,
  60_000,
  300_000,
  900_000,
  3_600_000,
  21_600_000,
] as const;

export interface DeadLetterNotification {
  eventId: string;
  endpointId: string;
  workspaceId: string;
  error: string;
  attemptCount: number;
}

export interface DeliveryWorkerOptions {
  db: DatabaseSync;
  fetcher?: typeof fetch;
  egressMode?: EgressMode;
  dnsLookup?: DnsLookupFn;
  pollIntervalMs?: number;
  backoffScheduleMs?: number[];
  disableJitter?: boolean;
  maxAttempts?: number;
  circuitFailureThreshold?: number;
  circuitCooldownMs?: number;
  workerId?: string;
  now?: () => Date;
  onDeadLetter?: (info: DeadLetterNotification) => void | Promise<void>;
}

export interface DeliveryWorker {
  readonly workerId: string;
  readonly maxAttempts: number;
  processNextJob: (nowOverride?: Date) => Promise<boolean>;
  drainDueJobs: (nowOverride?: Date) => Promise<number>;
  kick: () => void;
  start: () => void;
  stop: () => Promise<void>;
}

const MAX_RETRY_AFTER_MS = 24 * 60 * 60 * 1000;

export function retryAfterDelayMs(value: string | null, now: Date): number {
  if (!value) return 0;
  if (/^\d+$/.test(value)) return Math.min(Number(value) * 1000, MAX_RETRY_AFTER_MS);
  const date = new Date(value);
  // Date.parse also accepts arbitrary numbers and partial dates. Require an HTTP date.
  if (!Number.isFinite(date.getTime()) || date.toUTCString() !== value) return 0;
  return Math.min(Math.max(0, date.getTime() - now.getTime()), MAX_RETRY_AFTER_MS);
}

export function computeBackoffDelayMs(
  attemptNumber: number,
  backoffScheduleMs: readonly number[] = DEFAULT_BACKOFF_SCHEDULE_MS,
  disableJitter = false,
): number {
  const index = Math.min(Math.max(0, attemptNumber - 1), backoffScheduleMs.length - 1);
  const baseDelay = backoffScheduleMs[index] ?? DEFAULT_BACKOFF_SCHEDULE_MS[DEFAULT_BACKOFF_SCHEDULE_MS.length - 1];
  if (disableJitter || baseDelay <= 0) {
    return Math.max(0, baseDelay);
  }
  const jitter = 0.8 + Math.random() * 0.4;
  return Math.max(0, Math.round(baseDelay * jitter));
}

export function createDeliveryWorker(options: DeliveryWorkerOptions): DeliveryWorker {
  const {
    db,
    fetcher,
    egressMode,
    dnsLookup,
    pollIntervalMs = 250,
    backoffScheduleMs = [...DEFAULT_BACKOFF_SCHEDULE_MS],
    disableJitter = false,
    circuitFailureThreshold = 10,
    circuitCooldownMs = 300_000,
  } = options;
  const configuredMaxAttempts = options.maxAttempts;
  const maxAttempts = configuredMaxAttempts ?? 6;
  const workerId = options.workerId ?? `wrk_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const nowFn = options.now ?? (() => new Date());

  let pollTimer: ReturnType<typeof setInterval> | null = null;
  let kickTimer: ReturnType<typeof setImmediate> | null = null;
  let stopped = false;
  let activeDrain: Promise<number> | null = null;
  let kickPending = false;
  let jobMutex: Promise<void> = Promise.resolve();

  function withJobLock<T>(task: () => Promise<T>): Promise<T> {
    const run = jobMutex.then(task, task);
    jobMutex = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async function processNextJobUnlocked(nowOverride?: Date): Promise<boolean> {
    const visitedJobIds = new Set<string>();

    while (true) {
      const claimDate = nowOverride ?? nowFn();
      const claimIso = claimDate.toISOString();
      const claimMs = claimDate.getTime();

      let claimedJob: DeliveryJobSqlRow | null = null;
      let claimedEndpoint: EndpointSqlRow | null = null;
      let rescheduledAndContinue = false;

      db.exec("BEGIN IMMEDIATE");
      try {
        const jobRow = db
          .prepare(
            `SELECT * FROM delivery_jobs
             WHERE status IN ('queued', 'failed_retrying')
               AND next_run_at <= ?
             ORDER BY next_run_at ASC, created_at ASC, rowid ASC
             LIMIT 1`,
          )
          .get(claimIso) as DeliveryJobSqlRow | undefined;

        if (!jobRow || visitedJobIds.has(jobRow.id)) {
          db.exec("COMMIT");
          return false;
        }
        visitedJobIds.add(jobRow.id);

        const endpointRow = db
          .prepare("SELECT * FROM endpoints WHERE id = ?")
          .get(jobRow.endpoint_id) as EndpointSqlRow | undefined;

        const eventRow = db
          .prepare("SELECT id FROM webhook_events WHERE id = ?")
          .get(jobRow.event_id) as { id: string } | undefined;

        if (!endpointRow || !eventRow) {
          db.prepare(
            `UPDATE delivery_jobs
             SET status = 'dead_letter',
                 locked_by = NULL,
                 locked_at = NULL,
                 last_error = ?,
                 updated_at = ?
             WHERE id = ?`,
          ).run("Missing endpoint or webhook event", claimIso, jobRow.id);
          db.exec("COMMIT");
          return true;
        }

        if (endpointRow.circuit_state === "open") {
          const openedMs = endpointRow.circuit_opened_at
            ? Date.parse(endpointRow.circuit_opened_at)
            : 0;
          const cooldownUntilMs = Number.isNaN(openedMs) ? 0 : openedMs + circuitCooldownMs;

          if (cooldownUntilMs > claimMs) {
            const nextRunAt = new Date(Math.max(cooldownUntilMs, claimMs + 1)).toISOString();
            db.prepare(
              `UPDATE delivery_jobs
               SET next_run_at = ?, locked_by = NULL, locked_at = NULL, updated_at = ?
               WHERE id = ?`,
            ).run(nextRunAt, claimIso, jobRow.id);
            db.exec("COMMIT");
            rescheduledAndContinue = true;
          } else {
            db.prepare(
              "UPDATE endpoints SET circuit_state = 'half_open' WHERE id = ?",
            ).run(endpointRow.id);
            endpointRow.circuit_state = "half_open";
          }
        }

        if (!rescheduledAndContinue) {
          const claimResult = db
            .prepare(
              `UPDATE delivery_jobs
               SET status = 'processing',
                   locked_by = ?,
                   locked_at = ?,
                   updated_at = ?
               WHERE id = ?
                 AND status IN ('queued', 'failed_retrying')`,
            )
            .run(workerId, claimIso, claimIso, jobRow.id);

          if (Number(claimResult.changes) !== 1) {
            db.exec("COMMIT");
            return false;
          }

          claimedJob = jobRow;
          claimedEndpoint = endpointRow;
          db.exec("COMMIT");
        }
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }

      if (rescheduledAndContinue) {
        continue;
      }

      if (!claimedJob || !claimedEndpoint) {
        return false;
      }

      const job = mapDeliveryJobRow(claimedJob);
      const endpoint = mapEndpointRow(claimedEndpoint);
      const event = getEventById(db, job.eventId);

      if (!event) {
        const failIso = (nowOverride ?? nowFn()).toISOString();
        db.prepare(
          `UPDATE delivery_jobs
           SET status = 'dead_letter', locked_by = NULL, locked_at = NULL, last_error = ?, updated_at = ?
           WHERE id = ?`,
        ).run("Webhook event vanished prior to delivery", failIso, job.id);
        return true;
      }

      const triggerSource = job.attemptCount === 0 ? "initial" : "retry";
      let retryAfter: string | null = null;
      let ok = false;
      let lastError: string | null = null;

      try {
        const result = await forwardEvent(db, event, {
          targetUrl: endpoint.targetUrl,
          triggerSource,
          fetcher,
          egressMode,
          dnsLookup,
        });
        retryAfter = result.retryAfter;
        ok = result.attempt.ok;
        lastError = result.attempt.errorMessage;
      } catch (err) {
        ok = false;
        lastError = err instanceof Error ? err.message : String(err);
      }

      const finishDate = nowOverride ?? nowFn();
      const finishIso = finishDate.toISOString();
      const nextAttemptCount = job.attemptCount + 1;
      const effectiveMaxAttempts =
        configuredMaxAttempts !== undefined
          ? Math.min(job.maxAttempts, configuredMaxAttempts)
          : job.maxAttempts;

      let deadLetterInfo: DeadLetterNotification | null = null;
      db.exec("BEGIN IMMEDIATE");
      try {
        if (ok) {
          db.prepare(
            `UPDATE delivery_jobs
             SET status = 'succeeded',
                 attempt_count = ?,
                 locked_by = NULL,
                 locked_at = NULL,
                 last_error = NULL,
                 updated_at = ?
             WHERE id = ?`,
          ).run(nextAttemptCount, finishIso, job.id);

          db.prepare(
            `UPDATE endpoints
             SET circuit_state = 'closed',
                 consecutive_failures = 0,
                 circuit_opened_at = NULL
             WHERE id = ?`,
          ).run(endpoint.id);
        } else {
          const epRow = db
            .prepare("SELECT circuit_state, consecutive_failures FROM endpoints WHERE id = ?")
            .get(endpoint.id) as { circuit_state: string; consecutive_failures: number } | undefined;

          const nextFailures = Number(epRow?.consecutive_failures ?? 0) + 1;
          const shouldOpenCircuit =
            nextFailures >= circuitFailureThreshold || epRow?.circuit_state === "half_open";

          if (shouldOpenCircuit) {
            db.prepare(
              `UPDATE endpoints
               SET circuit_state = 'open',
                   consecutive_failures = ?,
                   circuit_opened_at = ?
               WHERE id = ?`,
            ).run(nextFailures, finishIso, endpoint.id);
          } else {
            db.prepare("UPDATE endpoints SET consecutive_failures = ? WHERE id = ?").run(
              nextFailures,
              endpoint.id,
            );
          }

          if (nextAttemptCount >= effectiveMaxAttempts) {
            const finalErr = lastError ?? "Max delivery attempts reached";
            db.prepare(
              `UPDATE delivery_jobs
               SET status = 'dead_letter',
                   attempt_count = ?,
                   locked_by = NULL,
                   locked_at = NULL,
                   last_error = ?,
                   updated_at = ?
               WHERE id = ?`,
            ).run(nextAttemptCount, finalErr, finishIso, job.id);

            db.prepare("UPDATE webhook_events SET delivery_status = 'dead_letter' WHERE id = ?").run(
              event.id,
            );
            deadLetterInfo = {
              eventId: event.id,
              endpointId: endpoint.id,
              workspaceId: endpoint.workspaceId,
              error: finalErr,
              attemptCount: nextAttemptCount,
            };
          } else {
            const localDelayMs = computeBackoffDelayMs(
              nextAttemptCount,
              backoffScheduleMs,
              disableJitter,
            );
            const delayMs = Math.max(localDelayMs, retryAfterDelayMs(retryAfter, finishDate));
            const nextRunAt = new Date(finishDate.getTime() + delayMs).toISOString();

            db.prepare(
              `UPDATE delivery_jobs
               SET status = 'failed_retrying',
                   attempt_count = ?,
                   next_run_at = ?,
                   locked_by = NULL,
                   locked_at = NULL,
                   last_error = ?,
                   updated_at = ?
               WHERE id = ?`,
            ).run(
              nextAttemptCount,
              nextRunAt,
              lastError ?? "Delivery attempt failed",
              finishIso,
              job.id,
            );
          }
        }

        db.exec("COMMIT");
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }

      if (deadLetterInfo && options.onDeadLetter) {
        await Promise.resolve(options.onDeadLetter(deadLetterInfo)).catch(() => undefined);
      }

      return true;
    }
  }

  function processNextJob(nowOverride?: Date): Promise<boolean> {
    return withJobLock(() => processNextJobUnlocked(nowOverride));
  }

  async function runDrainLoop(nowOverride?: Date): Promise<number> {
    let processedCount = 0;
    do {
      kickPending = false;
      while (await processNextJob(nowOverride)) {
        processedCount += 1;
      }
    } while (kickPending && !stopped);
    return processedCount;
  }

  async function drainDueJobs(nowOverride?: Date): Promise<number> {
    if (activeDrain) {
      await activeDrain;
      if (stopped) {
        return 0;
      }
    }

    const promise = runDrainLoop(nowOverride);
    activeDrain = promise;
    try {
      return await promise;
    } finally {
      if (activeDrain === promise) {
        activeDrain = null;
      }
    }
  }

  function kick(): void {
    if (stopped) {
      return;
    }
    if (activeDrain) {
      kickPending = true;
      return;
    }
    if (kickTimer) {
      return;
    }
    kickTimer = setImmediate(() => {
      kickTimer = null;
      if (stopped) {
        return;
      }
      void drainDueJobs().catch(() => {
        // Errors per-job are recorded in delivery_jobs/delivery_attempts.
      });
    });
    if (typeof kickTimer.unref === "function") {
      kickTimer.unref();
    }
  }

  function start(): void {
    stopped = false;
    if (pollTimer) {
      return;
    }
    pollTimer = setInterval(() => {
      if (stopped || activeDrain) {
        return;
      }
      void drainDueJobs().catch(() => {
        // Errors per-job are recorded in delivery_jobs/delivery_attempts.
      });
    }, pollIntervalMs);
    if (typeof pollTimer.unref === "function") {
      pollTimer.unref();
    }
  }

  async function stop(): Promise<void> {
    stopped = true;
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (kickTimer) {
      clearImmediate(kickTimer);
      kickTimer = null;
    }
    if (activeDrain) {
      await activeDrain;
    }
  }

  return {
    workerId,
    maxAttempts,
    processNextJob,
    drainDueJobs,
    kick,
    start,
    stop,
  };
}
