import { realpathSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import { dispatchWorkspaceAlerts } from "./alerts.ts";
import { createApp } from "./app.ts";
import { resolveAuthMode, type AuthMode } from "./auth.ts";
import type { MasterKeyInput } from "./crypto.ts";
import {
  createDatabase,
  getEndpointById,
  markAllConnectedTunnelsDisconnected,
} from "./db.ts";
import { createDemoState } from "./demo.ts";
import type { DnsLookupFn, EgressMode } from "./egress.ts";
import { createDriftScheduler } from "./scheduler.ts";
import { createTunnelGateway } from "./tunnel.ts";
import { createDeliveryWorker } from "./worker.ts";

export interface StartServerOptions {
  port?: number;
  hostname?: string;
  dbPath?: string;
  staticDir?: string;
  fetcher?: typeof fetch;
  egressMode?: EgressMode;
  dnsLookup?: DnsLookupFn;
  masterKey?: MasterKeyInput;
  authMode?: AuthMode;
  sessionSecret?: string;
  syncIngest?: boolean;
  pollIntervalMs?: number;
  backoffScheduleMs?: number[];
  disableJitter?: boolean;
  maxAttempts?: number;
  circuitFailureThreshold?: number;
  circuitCooldownMs?: number;
  tunnelDefaultTimeoutMs?: number;
  schedulerPollIntervalMs?: number;
  alertRetryBackoffMs?: number[];
}

export async function startServer(options?: StartServerOptions) {
  const port = options?.port ?? (Number(process.env.PORT) || 4521);
  const hostname = options?.hostname ?? (process.env.HOST ?? "127.0.0.1");
  if (process.env.NODE_ENV === "production") {
    const effectiveAuthMode = resolveAuthMode(options?.authMode);
    if (effectiveAuthMode === "none") {
      console.warn(
        "[hookledger] WARNING: HOOKLEDGER_AUTH_MODE=none in NODE_ENV=production exposes an unauthenticated owner workspace.",
      );
    } else if (!process.env.RESEND_API_KEY?.trim()) {
      console.warn(
        "[hookledger] WARNING: RESEND_API_KEY is unset in production; magic-link sign-in emails will not be delivered.",
      );
    }
  }
  const db = createDatabase(options?.dbPath);
  markAllConnectedTunnelsDisconnected(db);
  const demoState = createDemoState();

  const worker = createDeliveryWorker({
    db,
    fetcher: options?.fetcher,
    egressMode: options?.egressMode,
    dnsLookup: options?.dnsLookup,
    pollIntervalMs: options?.pollIntervalMs,
    backoffScheduleMs: options?.backoffScheduleMs,
    disableJitter: options?.disableJitter,
    maxAttempts: options?.maxAttempts,
    circuitFailureThreshold: options?.circuitFailureThreshold,
    circuitCooldownMs: options?.circuitCooldownMs,
    onDeadLetter: async (info) => {
      const endpointRow = getEndpointById(db, info.endpointId);
      await dispatchWorkspaceAlerts(
        db,
        {
          eventKind: "dead_letter",
          workspaceId: info.workspaceId,
          endpointId: info.endpointId,
          endpointName: endpointRow?.name ?? info.endpointId,
          provider: endpointRow?.provider,
          severity: "critical",
          title: "Webhook Event Moved to Dead Letter Queue",
          summary: `Event ${info.eventId} moved to dead_letter after ${info.attemptCount} attempts (${info.error}).`,
          details: {
            Event: info.eventId,
            Attempts: info.attemptCount,
            Error: info.error,
          },
        },
        {
          fetcher: options?.fetcher,
          egressMode: options?.egressMode,
          dnsLookup: options?.dnsLookup,
          masterKey: options?.masterKey,
          retryBackoffMs: options?.alertRetryBackoffMs,
        },
      );
    },
  });

  const tunnelGateway = createTunnelGateway({
    db,
    authMode: options?.authMode,
    defaultTimeoutMs: options?.tunnelDefaultTimeoutMs,
  });

  const scheduler = createDriftScheduler({
    db,
    fetcher: options?.fetcher,
    egressMode: options?.egressMode,
    dnsLookup: options?.dnsLookup,
    masterKey: options?.masterKey,
    pollIntervalMs: options?.schedulerPollIntervalMs,
    retryBackoffMs: options?.alertRetryBackoffMs,
  });

  let actualPort = port;
  const getBaseUrl = () => {
    const connectHost = hostname === "0.0.0.0" || hostname === "::" ? "127.0.0.1" : hostname;
    return `http://${connectHost}:${actualPort}`;
  };

  const app = createApp({
    db,
    demoState,
    getBaseUrl,
    fetcher: options?.fetcher,
    staticDir: options?.staticDir,
    egressMode: options?.egressMode,
    dnsLookup: options?.dnsLookup,
    masterKey: options?.masterKey,
    authMode: options?.authMode,
    sessionSecret: options?.sessionSecret,
    worker,
    tunnelGateway,
    scheduler,
    alertRetryBackoffMs: options?.alertRetryBackoffMs,
    syncIngest: options?.syncIngest,
  });

  const server = await new Promise<ReturnType<typeof serve>>((resolve) => {
    const httpServer = serve(
      {
        fetch: app.fetch,
        port,
        hostname,
      },
      (info: AddressInfo) => {
        actualPort = info.port;
        resolve(httpServer);
      },
    );
  });

  tunnelGateway.attach(server);
  worker.start();
  scheduler.start();

  return {
    app,
    db,
    demoState,
    worker,
    tunnelGateway,
    scheduler,
    server,
    port: actualPort,
    hostname,
    baseUrl: getBaseUrl(),
    close: async () => {
      tunnelGateway.closeAll();
      tunnelGateway.detach(server);
      await scheduler.stop();
      await worker.stop();
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      db.close();
    },
  };
}

const isMain =
  process.argv[1] !== undefined &&
  realpathSync(process.argv[1]) === realpathSync(import.meta.filename);

if (isMain) {
  const instance = await startServer();
  console.log(`HookLedger API listening on ${instance.baseUrl}`);

  let closing = false;
  const shutdown = async () => {
    if (closing) {
      return;
    }
    closing = true;
    await instance.close();
    process.exit(0);
  };

  process.on("SIGINT", () => {
    void shutdown();
  });
  process.on("SIGTERM", () => {
    void shutdown();
  });
}
