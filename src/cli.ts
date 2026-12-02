import type {
  DeliveryAttemptRecord,
  DriftAuditRecord,
  WebhookEventRecord,
} from "./shared/types.ts";

const DEFAULT_SERVER = "http://127.0.0.1:4521";

interface ParsedArgs {
  command: string | null;
  targetId: string | null;
  toUrl: string | null;
  serverUrl: string;
  apiKey: string | null;
  json: boolean;
  help: boolean;
}

function printUsage(): void {
  console.log(`HookLedger CLI

Usage:
  node src/cli.ts replay <eventId> [--to <url>] [--server <url>] [--api-key <key>] [--json]
  node src/cli.ts drift <endpointId> [--server <url>] [--api-key <key>] [--json]

Options:
  --to <url>       Override target URL (e.g. http://localhost:3000/webhooks/stripe)
  --server <url>   HookLedger API base URL (default: ${DEFAULT_SERVER})
  --api-key <key>  Workspace API key (or set HOOKLEDGER_API_KEY env var)
  --json           Print raw JSON response
  -h, --help       Show help
`);
}

function parseCliArgs(argv: string[]): ParsedArgs {
  let command: string | null = null;
  let targetId: string | null = null;
  let toUrl: string | null = null;
  let serverUrl = process.env.HOOKLEDGER_SERVER ?? DEFAULT_SERVER;
  let apiKey = process.env.HOOKLEDGER_API_KEY?.trim() || null;
  let json = false;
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

  throw new Error(`Unknown command: ${args.command}`);
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`Error: ${message}`);
  process.exit(1);
});
