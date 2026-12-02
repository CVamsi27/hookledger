import { realpathSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import { createApp } from "./app.ts";
import { createDatabase } from "./db.ts";
import { createDemoState } from "./demo.ts";

export interface StartServerOptions {
  port?: number;
  hostname?: string;
  dbPath?: string;
  staticDir?: string;
}

export async function startServer(options?: StartServerOptions) {
  const port = options?.port ?? (Number(process.env.PORT) || 4521);
  const hostname = options?.hostname ?? (process.env.HOST ?? "127.0.0.1");
  const db = createDatabase(options?.dbPath);
  const demoState = createDemoState();

  let actualPort = port;
  const getBaseUrl = () => {
    const connectHost = hostname === "0.0.0.0" || hostname === "::" ? "127.0.0.1" : hostname;
    return `http://${connectHost}:${actualPort}`;
  };

  const app = createApp({
    db,
    demoState,
    getBaseUrl,
    staticDir: options?.staticDir,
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

  return {
    app,
    db,
    demoState,
    server,
    port: actualPort,
    hostname,
    baseUrl: getBaseUrl(),
    close: async () => {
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

  const shutdown = async () => {
    await instance.close();
    process.exit(0);
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
