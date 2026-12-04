#!/usr/bin/env node
import { realpathSync } from "node:fs";
import type {
  DeliveryAttemptRecord,
  DriftAuditRecord,
  WebhookEventRecord,
} from "./shared/types.ts";

const DEFAULT_SERVER = "http://127.0.0.1:4521";

export interface ParsedArgs {
  command: string | null;
  targetId: string | null;
  toUrl: string | null;
  serverUrl: string;
  apiKey: string | null;
  json: boolean;
  once: boolean;
  help: boolean;
}

function printUsage(): void {
  console.log(`HookLedger CLI

Usage:
  hookledger replay <eventId> [--to <url>] [--server <url>] [--api-key <key>] [--json]
  hookledger drift <endpointId> [--server <url>] [--api-key <key>] [--json]
  hookledger listen <endpointId> --to <localUrl> [--server <url>] [--api-key <key>] [--once] [--json]
  (or run via: node src/cli.ts <command> ...)

Options:
  --to <url>       Target HTTP URL (required for listen, optional override for replay)
  --server <url>   HookLedger API base URL (default: ${DEFAULT_SERVER})
  --api-key <key>  Workspace API key (or set HOOKLEDGER_API_KEY env var)
  --once           Exit cleanly after forwarding a single tunneled event (listen only)
  --json           Print raw JSON / NDJSON output
  -h, --help       Show help
`);
}

export function parseCliArgs(argv: string[]): ParsedArgs {
  let command: string | null = null;
  let targetId: string | null = null;
  let toUrl: string | null = null;
  let serverUrl = process.env.HOOKLEDGER_SERVER ?? DEFAULT_SERVER;
  let apiKey = process.env.HOOKLEDGER_API_KEY?.trim() || null;
  let json = false;
  let once = false;
  let help = false;

  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      help = true;
      continue;
    }
    if (arg === "--json") {
      json = true;
      continue;
    }
    if (arg === "--once") {
      once = true;
      continue;
    }
    if (arg === "--to") {
      const value = argv[i + 1];
      if (!value || value.startsWith("-")) {
        throw new Error("Missing value for --to");
      }
      toUrl = value;
      i += 1;
      continue;
    }
    if (arg.startsWith("--to=")) {
      toUrl = arg.slice(5);
      continue;
    }
    if (arg === "--server") {
      const value = argv[i + 1];
      if (!value || value.startsWith("-")) {
        throw new Error("Missing value for --server");
      }
      serverUrl = value;
      i += 1;
      continue;
    }
    if (arg.startsWith("--server=")) {
      serverUrl = arg.slice(9);
      continue;
    }
    if (arg === "--api-key") {
      const value = argv[i + 1];
      if (!value || value.startsWith("-")) {
        throw new Error("Missing value for --api-key");
      }
      apiKey = value.trim();
      i += 1;
      continue;
    }
    if (arg.startsWith("--api-key=")) {
      const value = arg.slice(10).trim();
      if (!value) {
        throw new Error("Missing value for --api-key");
      }
      apiKey = value;
      continue;
    }
    if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    }
    positionals.push(arg);
  }

  command = positionals[0] ?? null;
  targetId = positionals[1] ?? null;
  if (positionals.length > 2) {
    throw new Error(`Unexpected extra arguments: ${positionals.slice(2).join(" ")}`);
  }

  let validatedServer: URL;
  try {
    validatedServer = new URL(serverUrl);
  } catch {
    throw new Error(`Invalid --server URL: ${serverUrl}`);
  }
  if (validatedServer.protocol !== "http:" && validatedServer.protocol !== "https:") {
    throw new Error(`--server must use http:// or https://: ${serverUrl}`);
  }

  if (toUrl !== null) {
    let validatedTo: URL;
    try {
      validatedTo = new URL(toUrl);
    } catch {
      throw new Error(`Invalid --to URL: ${toUrl}`);
    }
    if (validatedTo.protocol !== "http:" && validatedTo.protocol !== "https:") {
      throw new Error(`--to must use http:// or https://: ${toUrl}`);
    }
  }

  return {
    command,
    targetId,
    toUrl,
    serverUrl: serverUrl.replace(/\/+$/, ""),
    apiKey,
    json,
    once,
    help,
  };
}

function buildRequestHeaders(apiKey: string | null): Record<string, string> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }
  return headers;
}

async function readErrorMessage(response: Response): Promise<string> {
  const text = await response.text();
  try {
    const parsed = JSON.parse(text) as { error?: unknown };
    if (typeof parsed.error === "string") {
      return parsed.error;
    }
  } catch {
    // Use plain text fallback.
  }
  return text || `HTTP ${response.status} ${response.statusText}`;
}

async function runReplay(args: ParsedArgs): Promise<void> {
  if (!args.targetId) {
    throw new Error("Missing <eventId>. Usage: replay <eventId> [--to <url>]");
  }

  const payload: Record<string, string> = {
    triggerSource: args.toUrl ? "localhost_replay" : "cli",
  };
  if (args.toUrl) {
    payload.targetUrl = args.toUrl;
  }

  const response = await fetch(
    `${args.serverUrl}/api/events/${encodeURIComponent(args.targetId)}/replay`,
    {
      method: "POST",
      headers: buildRequestHeaders(args.apiKey),
      body: JSON.stringify(payload),
    },
  );

  if (!response.ok) {
    throw new Error(await readErrorMessage(response));
  }

  const data = (await response.json()) as {
    ok: boolean;
    event: WebhookEventRecord;
    attempt: DeliveryAttemptRecord;
  };

  if (args.json) {
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  const statusLabel = data.attempt.ok ? "DELIVERED" : "FAILED";
  console.log(`Replay ${statusLabel}`);
  console.log(`  Event ID:   ${data.event.id}`);
  console.log(`  Target URL: ${data.attempt.targetUrl}`);
  console.log(`  HTTP:       ${data.attempt.httpStatus ?? "network_error"}`);
  console.log(`  Latency:    ${data.attempt.latencyMs}ms`);
  console.log(`  Trigger:    ${data.attempt.triggerSource}`);
  if (data.attempt.errorMessage) {
    console.log(`  Error:      ${data.attempt.errorMessage}`);
  }
}

async function runDrift(args: ParsedArgs): Promise<void> {
  if (!args.targetId) {
    throw new Error("Missing <endpointId>. Usage: drift <endpointId>");
  }

  const response = await fetch(
    `${args.serverUrl}/api/endpoints/${encodeURIComponent(args.targetId)}/drift-audit`,
    {
      method: "POST",
      headers: buildRequestHeaders(args.apiKey),
      body: JSON.stringify({}),
    },
  );

  if (!response.ok) {
    throw new Error(await readErrorMessage(response));
  }

  const data = (await response.json()) as { audit: DriftAuditRecord };

  if (args.json) {
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  const { audit } = data;
  console.log(`Drift Audit ${audit.id} (Endpoint ${audit.endpointId})`);
  console.log(`  Source Mode:     ${audit.sourceMode}`);
  console.log(`  Checked:         ${audit.totalChecked}`);
  console.log(`  Synced:          ${audit.syncedCount}`);
  console.log(`  Churn Risks:     ${audit.churnRiskCount}`);
  console.log(`  Revenue Leaks:   ${audit.revenueLeakCount}`);
  console.log(`  Plan Mismatches: ${audit.planMismatchCount}`);

  const drifted = audit.items.filter((item) => item.driftKind !== "synced");
  if (drifted.length > 0) {
    console.log("\nDrifted Customers:");
    for (const item of drifted) {
      const label = item.customerEmail
        ? `${item.customerEmail} (${item.customerId})`
        : item.customerId;
      console.log(
        `  - [${item.driftKind}] ${label} | provider=${item.providerPlan ?? "-"}/${item.providerStatus ?? "-"} | app=${item.appPlan ?? "-"}/${item.appStatus ?? "-"} | latestEventId=${item.latestEventId ?? "-"}`,
      );
    }
  }
}

export function buildTunnelWsUrl(serverUrl: string, endpointId: string): string {
  const parsed = new URL(serverUrl);
  const wsProtocol = parsed.protocol === "https:" ? "wss:" : "ws:";
  const basePath = parsed.pathname.replace(/\/+$/, "");
  return `${wsProtocol}//${parsed.host}${basePath}/ws/tunnel/${encodeURIComponent(endpointId)}`;
}

export async function runListen(args: ParsedArgs): Promise<void> {
  if (!args.targetId) {
    throw new Error("Missing <endpointId>. Usage: listen <endpointId> --to <localUrl>");
  }
  if (!args.toUrl) {
    throw new Error("Missing --to <localUrl>. Usage: listen <endpointId> --to <localUrl>");
  }

  const endpointId = args.targetId;
  const localUrl = args.toUrl;
  const wsUrl = buildTunnelWsUrl(args.serverUrl, endpointId);
  let stopping = false;
  let attempt = 0;

  const onSigInt = () => {
    stopping = true;
  };
  process.once("SIGINT", onSigInt);
  process.once("SIGTERM", onSigInt);

  try {
    while (!stopping) {
      attempt += 1;
      const shouldContinue = await new Promise<boolean>((resolve, reject) => {
        const ws = new WebSocket(wsUrl);
        let ready = false;
        let handledOne = false;
        let activeFetches = 0;

        const stopListener = () => {
          stopping = true;
          try {
            ws.close(1000, "CLI shutting down");
          } catch {
            // Ignore close failures during shutdown.
          }
        };
        process.once("SIGINT", stopListener);
        process.once("SIGTERM", stopListener);

        const cleanupListeners = () => {
          process.off("SIGINT", stopListener);
          process.off("SIGTERM", stopListener);
        };

        ws.addEventListener("open", () => {
          ws.send(
            JSON.stringify({
              type: "auth",
              apiKey: args.apiKey ?? undefined,
              localTargetUrl: localUrl,
            }),
          );
        });

        ws.addEventListener("message", async (evt) => {
          let msg: Record<string, unknown>;
          try {
            const parsed = JSON.parse(String(evt.data)) as unknown;
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
              return;
            }
            msg = parsed as Record<string, unknown>;
          } catch {
            return;
          }

          if (msg.type === "error") {
            const errText =
              typeof msg.error === "string" ? msg.error : "Tunnel rejected by server";
            cleanupListeners();
            try {
              ws.close(4000, errText);
            } catch {
              // Ignore close failures.
            }
            reject(new Error(errText));
            return;
          }

          if (msg.type === "ready") {
            ready = true;
            attempt = 0;
            const sessionId = typeof msg.sessionId === "string" ? msg.sessionId : "unknown";
            if (args.json) {
              console.log(
                JSON.stringify({
                  type: "ready",
                  sessionId,
                  endpointId,
                  localTargetUrl: localUrl,
                }),
              );
            } else {
              console.log(
                `Tunnel connected (${sessionId}) -> forwarding ${endpointId} to ${localUrl}`,
              );
            }
            return;
          }

          if (msg.type === "deliver_request" && typeof msg.requestId === "string") {
            activeFetches += 1;
            const requestId = msg.requestId;
            const eventId = typeof msg.eventId === "string" ? msg.eventId : "unknown";
            const eventType = typeof msg.eventType === "string" ? msg.eventType : "unknown";
            const rawBody = typeof msg.rawBody === "string" ? msg.rawBody : "";
            const headersObj: Record<string, string> = {};
            if (msg.headers && typeof msg.headers === "object" && !Array.isArray(msg.headers)) {
              for (const [k, v] of Object.entries(msg.headers as Record<string, unknown>)) {
                if (typeof v === "string") {
                  headersObj[k] = v;
                }
              }
            }

            const startedAt = performance.now();
            let httpStatus: number | null = null;
            let ok = false;
            let responseBody: string | null = null;
            let errorMessage: string | null = null;

            try {
              const localRes = await fetch(localUrl, {
                method: "POST",
                headers: headersObj,
                body: rawBody,
              });
              httpStatus = localRes.status;
              ok = localRes.ok;
              const text = await localRes.text();
              responseBody = text.length > 4000 ? `${text.slice(0, 4000)}…` : text;
              if (!ok) {
                errorMessage = `HTTP ${localRes.status} ${localRes.statusText || ""}`.trim();
              }
            } catch (err) {
              ok = false;
              errorMessage = err instanceof Error ? err.message : String(err);
            } finally {
              activeFetches -= 1;
            }

            const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));
            ws.send(
              JSON.stringify({
                type: "deliver_response",
                requestId,
                httpStatus,
                ok,
                latencyMs,
                responseBody,
                errorMessage,
              }),
            );

            if (args.json) {
              console.log(
                JSON.stringify({
                  type: "delivered",
                  eventId,
                  eventType,
                  httpStatus,
                  ok,
                  latencyMs,
                  localTargetUrl: localUrl,
                }),
              );
            } else {
              console.log(
                `[${ok ? "OK" : "ERR"}] ${eventType} (${eventId}) -> ${localUrl} HTTP ${httpStatus ?? "err"} (${latencyMs}ms)`,
              );
            }

            if (args.once && !handledOne) {
              handledOne = true;
              stopping = true;
              setTimeout(() => {
                if (activeFetches === 0) {
                  try {
                    ws.close(1000, "Completed --once delivery");
                  } catch {
                    // Ignore close error.
                  }
                }
              }, 25);
            }
          }
        });

        ws.addEventListener("close", (closeEvt) => {
          cleanupListeners();
          if (stopping || handledOne || closeEvt.code === 1000) {
            resolve(false);
            return;
          }
          if (!ready && closeEvt.code >= 4000) {
            reject(new Error(closeEvt.reason || `Tunnel closed (${closeEvt.code})`));
            return;
          }
          resolve(true);
        });

        ws.addEventListener("error", () => {
          // Handled via close listener unless still unopened.
        });
      });

      if (!shouldContinue || stopping) {
        break;
      }

      const delayMs = Math.min(5_000, 1_000 * attempt);
      if (!args.json) {
        console.log(`Tunnel disconnected; reconnecting in ${delayMs}ms...`);
      }
      await new Promise((r) => setTimeout(r, delayMs));
    }
  } finally {
    process.off("SIGINT", onSigInt);
    process.off("SIGTERM", onSigInt);
  }
}

async function main(): Promise<void> {
  const args = parseCliArgs(process.argv.slice(2));
  if (args.help || !args.command) {
    printUsage();
    if (!args.help) {
      process.exitCode = 1;
    }
    return;
  }

  if (args.command === "replay") {
    await runReplay(args);
    return;
  }
  if (args.command === "drift") {
    await runDrift(args);
    return;
  }
  if (args.command === "listen") {
    await runListen(args);
    return;
  }

  throw new Error(`Unknown command: ${args.command}`);
}

const isCliMain =
  process.argv[1] !== undefined &&
  realpathSync(process.argv[1]) === realpathSync(import.meta.filename);

if (isCliMain) {
  main().catch((err) => {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`Error: ${message}`);
    process.exit(1);
  });
}
