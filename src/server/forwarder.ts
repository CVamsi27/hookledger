import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { getEndpointById, getEventById, mapAttemptRow } from "./db.ts";
import type { DeliveryAttemptSqlRow } from "./db.ts";
import { safeOutboundFetch } from "./egress.ts";
import type { DnsLookupFn, EgressMode } from "./egress.ts";
import type { DeliveryAttemptRecord, WebhookEventRecord } from "../shared/types.ts";

export interface ForwardEventOptions {
  targetUrl?: string;
  triggerSource?: string;
  fetcher?: typeof fetch;
  timeoutMs?: number;
  egressMode?: EgressMode;
  dnsLookup?: DnsLookupFn;
}

export interface ForwardEventResult {
  attempt: DeliveryAttemptRecord;
  retryAfter: string | null;
  event: WebhookEventRecord;
}

const STRIPPED_HEADERS = new Set([
  "host",
  "content-length",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "accept-encoding",
  "te",
  "trailer",
  "upgrade",
]);

export function buildOutboundHeaders(
  storedHeaders: Record<string, string>,
  eventId: string,
  attemptNumber: number,
): Record<string, string> {
  const outbound: Record<string, string> = {};

  for (const [key, value] of Object.entries(storedHeaders)) {
    const lower = key.toLowerCase();
    if (STRIPPED_HEADERS.has(lower) || lower.startsWith("x-hookledger-")) {
      continue;
    }
    if (typeof value === "string" && value.length > 0) {
      outbound[key] = value;
    }
  }

  const hasContentType = Object.keys(outbound).some((k) => k.toLowerCase() === "content-type");
  if (!hasContentType) {
    outbound["content-type"] = "application/json";
  }

  outbound["X-HookLedger-Event-Id"] = eventId;
  outbound["X-HookLedger-Attempt"] = String(attemptNumber);
  return outbound;
}

export async function forwardEvent(
  db: DatabaseSync,
  event: WebhookEventRecord,
  options?: ForwardEventOptions,
): Promise<ForwardEventResult> {
  const endpoint = options?.targetUrl ? null : getEndpointById(db, event.endpointId);
  const targetUrl = options?.targetUrl ?? endpoint?.targetUrl;
  if (!targetUrl) {
    throw new Error(`No target URL resolved for event ${event.id}`);
  }

  const countRow = db
    .prepare("SELECT COUNT(*) AS count FROM delivery_attempts WHERE event_id = ?")
    .get(event.id) as { count: number } | undefined;
  const attemptNumber = Number(countRow?.count ?? 0) + 1;

  const triggerSource = options?.triggerSource ?? "initial";
  const fetcher = options?.fetcher ?? fetch;
  const timeoutMs = options?.timeoutMs ?? 10_000;
  const headers = buildOutboundHeaders(event.headers, event.id, attemptNumber);

  const startedAt = performance.now();
  let retryAfter: string | null = null;
  let httpStatus: number | null = null;
  let ok = false;
  let responseBody: string | null = null;
  let errorMessage: string | null = null;

  try {
    const response = await safeOutboundFetch(
      targetUrl,
      {
        method: "POST",
        headers,
        body: event.rawBody,
        signal: AbortSignal.timeout(timeoutMs),
      },
      {
        fetcher,
        egressMode: options?.egressMode,
        dnsLookup: options?.dnsLookup,
      },
    );

    httpStatus = response.status;
    if (httpStatus === 429 || httpStatus === 503) retryAfter = response.headers.get("retry-after");
    ok = response.ok;
    const text = await response.text();
    responseBody = text.length > 4000 ? `${text.slice(0, 4000)}…` : text;
    if (!response.ok) {
      errorMessage = `HTTP ${response.status} ${response.statusText || ""}`.trim();
    }
  } catch (err) {
    ok = false;
    errorMessage = err instanceof Error ? err.message : String(err);
  }

  const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));
  const attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const createdAt = new Date().toISOString();
  const nextStatus = ok ? "delivered" : "failed";

  db.prepare(
    `INSERT INTO delivery_attempts (
      id, event_id, delivery_channel, target_url, trigger_source, http_status, ok, latency_ms, response_body, error_message, created_at
    ) VALUES (?, ?, 'http', ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    attemptId,
    event.id,
    targetUrl,
    triggerSource,
    httpStatus,
    ok ? 1 : 0,
    latencyMs,
    responseBody,
    errorMessage,
    createdAt,
  );

  db.prepare("UPDATE webhook_events SET delivery_status = ? WHERE id = ?").run(
    nextStatus,
    event.id,
  );

  if (ok && triggerSource !== "initial" && triggerSource !== "retry") {
    db.prepare(
      `UPDATE delivery_jobs
       SET status = 'succeeded', locked_by = NULL, locked_at = NULL, last_error = NULL, updated_at = ?
       WHERE event_id = ? AND status IN ('queued', 'failed_retrying', 'dead_letter')`,
    ).run(createdAt, event.id);

    db.prepare(
      `UPDATE endpoints
       SET circuit_state = 'closed',
           consecutive_failures = 0,
           circuit_opened_at = NULL
       WHERE id = ?`,
    ).run(event.endpointId);
  }

  if (triggerSource === "heal" && ok) {
    db.prepare(
      "UPDATE drift_items SET healed_at = ? WHERE latest_event_id = ? AND healed_at IS NULL",
    ).run(createdAt, event.id);
  }

  const attemptRow = db
    .prepare("SELECT * FROM delivery_attempts WHERE id = ?")
    .get(attemptId) as unknown as DeliveryAttemptSqlRow;
  const updatedEvent = getEventById(db, event.id);
  if (!updatedEvent) {
    throw new Error(`Event ${event.id} vanished after delivery attempt`);
  }

  return {
    attempt: mapAttemptRow(attemptRow),
    retryAfter,
    event: updatedEvent,
  };
}
