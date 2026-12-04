import { createHmac, timingSafeEqual } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { MasterKeyInput } from "./crypto.ts";
import {
  decryptAlertChannelSigningSecret,
  decryptAlertChannelTarget,
  listAlertChannelRowsForWorkspace,
  recordAlertDelivery,
  type AlertChannelSqlRow,
} from "./db.ts";
import {
  EgressBlockedError,
  safeOutboundFetch,
  type DnsLookupFn,
  type EgressMode,
} from "./egress.ts";
import type {
  AlertDeliveryRecord,
  AlertEventKind,
} from "../shared/types.ts";

export interface AlertDispatchContext {
  eventKind: AlertEventKind;
  workspaceId: string;
  endpointId?: string | null;
  endpointName?: string;
  provider?: string;
  title: string;
  summary: string;
  severity: "critical" | "warning" | "info";
  details?: Record<string, string | number | null>;
}

export interface AlertDispatcherOptions {
  fetcher?: typeof fetch;
  egressMode?: EgressMode;
  dnsLookup?: DnsLookupFn;
  masterKey?: MasterKeyInput;
  retryBackoffMs?: number[];
  resendApiKey?: string;
  emailFrom?: string;
}

const DEFAULT_RETRY_BACKOFF_MS = [150, 450];

export function signAlertWebhook(
  rawBody: string,
  secret: string,
  timestampSec = Math.floor(Date.now() / 1000),
): string {
  const sigHex = createHmac("sha256", secret)
    .update(`${timestampSec}.${rawBody}`, "utf8")
    .digest("hex");
  return `t=${timestampSec},v1=${sigHex}`;
}

export function verifyAlertWebhookSignature(
  rawBody: string,
  signatureHeader: string | null | undefined,
  secret: string,
): boolean {
  if (!signatureHeader || !secret) {
    return false;
  }
  const parts = new Map<string, string>();
  for (const segment of signatureHeader.split(",")) {
    const eq = segment.indexOf("=");
    if (eq > 0) {
      parts.set(segment.slice(0, eq).trim(), segment.slice(eq + 1).trim());
    }
  }
  const ts = parts.get("t");
  const v1 = parts.get("v1");
  if (!ts || !v1 || !/^\d+$/.test(ts) || !/^[0-9a-f]{64}$/i.test(v1)) {
    return false;
  }
  const expected = createHmac("sha256", secret)
    .update(`${ts}.${rawBody}`, "utf8")
    .digest("hex");
  const expectedBuf = Buffer.from(expected, "hex");
  const actualBuf = Buffer.from(v1.toLowerCase(), "hex");
  return expectedBuf.length === actualBuf.length && timingSafeEqual(expectedBuf, actualBuf);
}

export function formatSlackAlertPayload(context: AlertDispatchContext): Record<string, unknown> {
  const fields: Array<{ type: string; text: string }> = [];
  if (context.endpointName) {
    fields.push({ type: "mrkdwn", text: `*Endpoint:*\n${context.endpointName}` });
  }
  if (context.provider) {
    fields.push({ type: "mrkdwn", text: `*Provider:*\n${context.provider}` });
  }
  if (context.details) {
    for (const [k, v] of Object.entries(context.details)) {
      if (v !== null && v !== undefined) {
        fields.push({ type: "mrkdwn", text: `*${k}:*\n\`${String(v)}\`` });
      }
    }
  }

  return {
    text: `[HookLedger] ${context.title} — ${context.summary}`,
    blocks: [
      {
        type: "header",
        text: {
          type: "plain_text",
          text: `HookLedger: ${context.title}`,
          emoji: false,
        },
      },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: context.summary,
        },
      },
      ...(fields.length > 0
        ? [
            {
              type: "section",
              fields: fields.slice(0, 10),
            },
          ]
        : []),
    ],
  };
}

export function formatDiscordAlertPayload(context: AlertDispatchContext): Record<string, unknown> {
  const color =
    context.severity === "critical"
      ? 0xef4444
      : context.severity === "warning"
        ? 0xf59e0b
        : 0x10b981;

  const fields: Array<{ name: string; value: string; inline: boolean }> = [];
  if (context.endpointName) {
    fields.push({ name: "Endpoint", value: context.endpointName, inline: true });
  }
  if (context.provider) {
    fields.push({ name: "Provider", value: context.provider, inline: true });
  }
  if (context.details) {
    for (const [k, v] of Object.entries(context.details)) {
      if (v !== null && v !== undefined) {
        fields.push({ name: k, value: String(v), inline: true });
      }
    }
  }

  return {
    content: `[HookLedger] ${context.title}`,
    embeds: [
      {
        title: context.title,
        description: context.summary,
        color,
        fields,
        timestamp: new Date().toISOString(),
      },
    ],
  };
}

export function formatWebhookAlertPayload(context: AlertDispatchContext): Record<string, unknown> {
  return {
    service: "hookledger",
    eventKind: context.eventKind,
    severity: context.severity,
    workspaceId: context.workspaceId,
    endpointId: context.endpointId ?? null,
    endpointName: context.endpointName ?? null,
    provider: context.provider ?? null,
    title: context.title,
    summary: context.summary,
    details: context.details ?? {},
    sentAt: new Date().toISOString(),
  };
}

async function sendWithRetry(
  url: string,
  headers: Record<string, string>,
  rawBody: string,
  options: AlertDispatcherOptions,
): Promise<{ status: "sent" | "failed"; httpStatus: number | null; errorMessage: string | null }> {
  const backoffs = options.retryBackoffMs ?? DEFAULT_RETRY_BACKOFF_MS;
  const maxAttempts = backoffs.length + 1;
  let lastHttpStatus: number | null = null;
  let lastError: string | null = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      const response = await safeOutboundFetch(
        url,
        {
          method: "POST",
          headers,
          body: rawBody,
          signal: AbortSignal.timeout(10_000),
        },
        {
          fetcher: options.fetcher,
          egressMode: options.egressMode,
          dnsLookup: options.dnsLookup,
        },
      );

      lastHttpStatus = response.status;
      if (response.ok) {
        return { status: "sent", httpStatus: response.status, errorMessage: null };
      }

      const bodySnippet = (await response.text().catch(() => "")).slice(0, 300);
      lastError = `HTTP ${response.status}${bodySnippet ? `: ${bodySnippet}` : ""}`;

      // Do not retry client 4xx responses (except 429 rate limits).
      if (response.status >= 400 && response.status < 500 && response.status !== 429) {
        return { status: "failed", httpStatus: response.status, errorMessage: lastError };
      }
    } catch (err) {
      if (err instanceof EgressBlockedError) {
        return {
          status: "failed",
          httpStatus: null,
          errorMessage: err.message,
        };
      }
      lastError = err instanceof Error ? err.message : String(err);
      lastHttpStatus = null;
    }

    if (attempt < maxAttempts) {
      const delay = backoffs[attempt - 1] ?? 150;
      if (delay > 0) {
        await new Promise((resolve) => setTimeout(resolve, delay));
      }
    }
  }

  return {
    status: "failed",
    httpStatus: lastHttpStatus,
    errorMessage: lastError ?? "Alert dispatch failed",
  };
}

export async function dispatchSingleAlertChannel(
  db: DatabaseSync,
  channelRow: AlertChannelSqlRow,
  context: AlertDispatchContext,
  options: AlertDispatcherOptions = {},
): Promise<AlertDeliveryRecord> {
  const target = decryptAlertChannelTarget(channelRow, options.masterKey);
  const signingSecret = decryptAlertChannelSigningSecret(channelRow, options.masterKey);

  if (channelRow.kind === "email") {
    const resendApiKey =
      options.resendApiKey?.trim() || process.env.RESEND_API_KEY?.trim() || "";
    const emailFrom =
      options.emailFrom?.trim() ||
      process.env.HOOKLEDGER_EMAIL_FROM?.trim() ||
      "HookLedger <alerts@hookledger.dev>";

    if (!resendApiKey) {
      return recordAlertDelivery(db, {
        workspaceId: context.workspaceId,
        channelId: channelRow.id,
        endpointId: context.endpointId ?? null,
        eventKind: context.eventKind,
        status: "sent",
        httpStatus: null,
        errorMessage: null,
      });
    }

    const fetcher = options.fetcher ?? fetch;
    try {
      const res = await fetcher("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${resendApiKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from: emailFrom,
          to: [target],
          subject: `[HookLedger] ${context.title}`,
          text: `${context.title}\n\n${context.summary}`,
        }),
      });
      return recordAlertDelivery(db, {
        workspaceId: context.workspaceId,
        channelId: channelRow.id,
        endpointId: context.endpointId ?? null,
        eventKind: context.eventKind,
        status: res.ok ? "sent" : "failed",
        httpStatus: res.status,
        errorMessage: res.ok ? null : `Resend HTTP ${res.status}`,
      });
    } catch (err) {
      return recordAlertDelivery(db, {
        workspaceId: context.workspaceId,
        channelId: channelRow.id,
        endpointId: context.endpointId ?? null,
        eventKind: context.eventKind,
        status: "failed",
        httpStatus: null,
        errorMessage: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const payload =
    channelRow.kind === "slack"
      ? formatSlackAlertPayload(context)
      : channelRow.kind === "discord"
        ? formatDiscordAlertPayload(context)
        : formatWebhookAlertPayload(context);

  const rawBody = JSON.stringify(payload);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "User-Agent": "HookLedger-Alerts/1.0",
  };
  if (signingSecret) {
    headers["X-HookLedger-Signature"] = signAlertWebhook(rawBody, signingSecret);
  }

  const outcome = await sendWithRetry(target, headers, rawBody, options);
  return recordAlertDelivery(db, {
    workspaceId: context.workspaceId,
    channelId: channelRow.id,
    endpointId: context.endpointId ?? null,
    eventKind: context.eventKind,
    status: outcome.status,
    httpStatus: outcome.httpStatus,
    errorMessage: outcome.errorMessage,
  });
}

export async function dispatchWorkspaceAlerts(
  db: DatabaseSync,
  context: AlertDispatchContext,
  options: AlertDispatcherOptions = {},
): Promise<AlertDeliveryRecord[]> {
  const channels = listAlertChannelRowsForWorkspace(db, context.workspaceId).filter((ch) => {
    if (ch.enabled !== 1) return false;
    if (context.eventKind === "drift_detected") return ch.notify_on_drift === 1;
    if (context.eventKind === "dead_letter") return ch.notify_on_dlq === 1;
    return true;
  });

  const deliveries: AlertDeliveryRecord[] = [];
  for (const ch of channels) {
    const record = await dispatchSingleAlertChannel(db, ch, context, options);
    deliveries.push(record);
  }
  return deliveries;
}
