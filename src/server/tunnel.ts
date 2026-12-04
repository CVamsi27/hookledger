import { createHash, randomUUID } from "node:crypto";
import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import type { DatabaseSync } from "node:sqlite";
import {
  authenticateBearerApiKey,
  hasRequiredRole,
  resolveAuthMode,
  type AuthContext,
  type AuthMode,
} from "./auth.ts";
import {
  ensureLocalOssWorkspace,
  getEndpointByIdForWorkspace,
  insertTunnelSession,
  listActiveTunnelSessionsForWorkspace,
  mapAttemptRow,
  markTunnelSessionDisconnected,
  touchTunnelSessionHeartbeat,
  writeAuditLog,
  type DeliveryAttemptSqlRow,
} from "./db.ts";
import { buildOutboundHeaders } from "./forwarder.ts";
import type {
  DeliveryAttemptRecord,
  TunnelSessionRecord,
  WebhookEventRecord,
} from "../shared/types.ts";

const WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME_BYTES = 2 * 1024 * 1024;
const AUTH_TIMEOUT_MS = 5_000;
const HEARTBEAT_INTERVAL_MS = 20_000;

export class TunnelUnavailableError extends Error {
  readonly statusCode: number;

  constructor(message: string, statusCode = 409) {
    super(message);
    this.name = "TunnelUnavailableError";
    this.statusCode = statusCode;
  }
}

export interface UpgradeCapableServer {
  on: (
    event: "upgrade",
    listener: (req: IncomingMessage, socket: Duplex, head: Buffer) => void,
  ) => unknown;
  off?: (
    event: "upgrade",
    listener: (req: IncomingMessage, socket: Duplex, head: Buffer) => void,
  ) => unknown;
}

export interface TunnelGatewayOptions {
  db: DatabaseSync;
  authMode?: AuthMode;
  defaultTimeoutMs?: number;
}

export interface TunnelDeliveryOptions {
  triggerSource?: string;
  timeoutMs?: number;
}

export interface TunnelDeliveryResult {
  attempt: DeliveryAttemptRecord;
  event: WebhookEventRecord;
  session: TunnelSessionRecord;
}

export interface TunnelGateway {
  attach: (server: UpgradeCapableServer) => void;
  detach: (server: UpgradeCapableServer) => void;
  deliverViaTunnel: (
    endpointId: string,
    event: WebhookEventRecord,
    options?: TunnelDeliveryOptions,
  ) => Promise<TunnelDeliveryResult>;
  listActiveSessions: (workspaceId: string) => TunnelSessionRecord[];
  getActiveCount: (endpointId: string) => number;
  closeAll: () => void;
}

interface PendingDelivery {
  requestId: string;
  resolve: (msg: {
    httpStatus: number | null;
    ok: boolean;
    latencyMs: number;
    responseBody: string | null;
    errorMessage: string | null;
  }) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface ActiveTunnel {
  session: TunnelSessionRecord;
  socket: Duplex;
  sendFrame: (opcode: number, payload: Buffer) => void;
  close: (code?: number, reason?: string) => void;
  pending: Map<string, PendingDelivery>;
  closed: boolean;
}

function encodeWsFrame(opcode: number, payload: Buffer): Buffer {
  const len = payload.length;
  let header: Buffer;

  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65_536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }

  return Buffer.concat([header, payload]);
}

function encodeClosePayload(code: number, reason: string): Buffer {
  const reasonBuf = Buffer.from(reason.slice(0, 120), "utf8");
  const out = Buffer.allocUnsafe(2 + reasonBuf.length);
  out.writeUInt16BE(code, 0);
  reasonBuf.copy(out, 2);
  return out;
}

function parseTunnelRoute(rawUrl: string | undefined): string | null {
  try {
    const parsed = new URL(rawUrl ?? "/", "http://127.0.0.1");
    const prefix = "/ws/tunnel/";
    if (!parsed.pathname.startsWith(prefix)) {
      return null;
    }
    const rest = parsed.pathname.slice(prefix.length);
    if (!rest || rest.includes("/")) {
      return null;
    }
    return decodeURIComponent(rest);
  } catch {
    return null;
  }
}

function isValidLocalTargetUrl(value: unknown): value is string {
  if (typeof value !== "string" || !value.trim()) {
    return false;
  }
  try {
    const parsed = new URL(value.trim());
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function writeHttpRejection(socket: Duplex, statusCode: number, statusText: string): void {
  if (socket.destroyed) {
    return;
  }
  socket.write(
    `HTTP/1.1 ${statusCode} ${statusText}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`,
  );
  socket.destroy();
}

export function createTunnelGateway(options: TunnelGatewayOptions): TunnelGateway {
  const { db } = options;
  const authMode = resolveAuthMode(options.authMode);
  const defaultTimeoutMs = options.defaultTimeoutMs ?? 15_000;
  const activeByEndpoint = new Map<string, ActiveTunnel[]>();
  const allConnections = new Set<ActiveTunnel>();

  function resolveTunnelAuth(
    bearerToken: string | null | undefined,
  ): { ok: true; auth: AuthContext } | { ok: false; code: number; error: string } {
    const token = bearerToken?.trim() ?? "";
    if (token.length > 0) {
      const authenticated = authenticateBearerApiKey(db, token, authMode);
      if (!authenticated) {
        return { ok: false, code: 4001, error: "Invalid or revoked API key" };
      }
      if (!hasRequiredRole(authenticated.workspace.role, "member")) {
        return { ok: false, code: 4003, error: "API key requires member or owner role" };
      }
      return { ok: true, auth: authenticated };
    }

    if (authMode === "none") {
      const local = ensureLocalOssWorkspace(db);
      return {
        ok: true,
        auth: {
          authMode: "none",
          authMethod: "local_oss",
          user: local.user,
          workspace: local.workspace,
          apiKeyId: null,
        },
      };
    }

    return { ok: false, code: 4001, error: "API key required to open tunnel" };
  }

  function handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): void {
    const endpointId = parseTunnelRoute(req.url);
    if (!endpointId) {
      writeHttpRejection(socket, 404, "Not Found");
      return;
    }

    const upgradeHeader = String(req.headers.upgrade ?? "").toLowerCase();
    const wsKey = req.headers["sec-websocket-key"];
    if (upgradeHeader !== "websocket" || typeof wsKey !== "string" || !wsKey.trim()) {
      writeHttpRejection(socket, 400, "Bad Request");
      return;
    }

    const headerAuth = req.headers.authorization;
    const headerBearer =
      typeof headerAuth === "string" && headerAuth.toLowerCase().startsWith("bearer ")
        ? headerAuth.slice(7).trim()
        : null;

    const acceptKey = createHash("sha1")
      .update(`${wsKey.trim()}${WS_MAGIC_GUID}`, "utf8")
      .digest("base64");

    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${acceptKey}`,
        "",
        "",
      ].join("\r\n"),
    );

    let buffer: Buffer = Buffer.alloc(0);
    let fragmentedChunks: Buffer[] = [];
    let fragmentedOpcode: number | null = null;
    let fragmentedBytes = 0;
    let activeTunnel: ActiveTunnel | null = null;
    let closed = false;
    let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
    let authTimer: ReturnType<typeof setTimeout> | null = null;

    const sendFrame = (opcode: number, payload: Buffer) => {
      if (closed || socket.destroyed || !socket.writable) {
        return;
      }
      socket.write(encodeWsFrame(opcode, payload));
    };

    const sendJson = (obj: unknown) => {
      sendFrame(0x1, Buffer.from(JSON.stringify(obj), "utf8"));
    };

    const cleanupConnection = (closeReason: string) => {
      if (closed) {
        return;
      }
      closed = true;
      if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
      if (authTimer) {
        clearTimeout(authTimer);
        authTimer = null;
      }

      if (activeTunnel) {
        activeTunnel.closed = true;
        allConnections.delete(activeTunnel);
        const list = activeByEndpoint.get(endpointId);
        if (list) {
          const filtered = list.filter((item) => item !== activeTunnel);
          if (filtered.length > 0) {
            activeByEndpoint.set(endpointId, filtered);
          } else {
            activeByEndpoint.delete(endpointId);
          }
        }

        for (const pending of activeTunnel.pending.values()) {
          clearTimeout(pending.timer);
          pending.resolve({
            httpStatus: null,
            ok: false,
            latencyMs: 0,
            responseBody: null,
            errorMessage: closeReason,
          });
        }
        activeTunnel.pending.clear();

        try {
          markTunnelSessionDisconnected(db, activeTunnel.session.id);
        } catch {
          // Ignore DB close errors during shutdown.
        }
      }
    };

    const closeSocket = (code = 1000, reason = "Closed") => {
      if (!closed && socket.writable && !socket.destroyed) {
        try {
          sendFrame(0x8, encodeClosePayload(code, reason));
        } catch {
          // Ignore write failures during close.
        }
      }
      cleanupConnection(reason);
      if (!socket.destroyed) {
        socket.end();
        socket.destroy();
      }
    };

    authTimer = setTimeout(() => {
      if (!activeTunnel && !closed) {
        sendJson({ type: "error", code: "auth_timeout", error: "Authentication handshake timed out" });
        closeSocket(4001, "Auth timeout");
      }
    }, AUTH_TIMEOUT_MS);

    const handleTextMessage = (rawText: string) => {
      let msg: Record<string, unknown>;
      try {
        const parsed = JSON.parse(rawText) as unknown;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return;
        }
        msg = parsed as Record<string, unknown>;
      } catch {
        return;
      }

      if (msg.type === "auth") {
        if (activeTunnel) {
          return;
        }
        if (authTimer) {
          clearTimeout(authTimer);
          authTimer = null;
        }

        const candidateKey =
          typeof msg.apiKey === "string" && msg.apiKey.trim().length > 0
            ? msg.apiKey.trim()
            : headerBearer;
        const authResult = resolveTunnelAuth(candidateKey);
        if (!authResult.ok) {
          sendJson({ type: "error", code: "unauthorized", error: authResult.error });
          closeSocket(authResult.code, authResult.error);
          return;
        }

        const endpoint = getEndpointByIdForWorkspace(
          db,
          endpointId,
          authResult.auth.workspace.id,
        );
        if (!endpoint) {
          sendJson({ type: "error", code: "not_found", error: "Endpoint not found in workspace" });
          closeSocket(4004, "Endpoint not found");
          return;
        }

        if (!isValidLocalTargetUrl(msg.localTargetUrl)) {
          sendJson({
            type: "error",
            code: "invalid_target",
            error: "localTargetUrl must be a valid http:// or https:// URL",
          });
          closeSocket(4000, "Invalid localTargetUrl");
          return;
        }

        const localTargetUrl = msg.localTargetUrl.trim();
        const session = insertTunnelSession(db, {
          workspaceId: authResult.auth.workspace.id,
          endpointId: endpoint.id,
          apiKeyId: authResult.auth.apiKeyId ?? null,
          localTargetUrl,
        });

        writeAuditLog(db, {
          workspaceId: authResult.auth.workspace.id,
          actorType: authResult.auth.authMethod === "api_key" ? "api_key" : "system",
          actorId: authResult.auth.apiKeyId ?? authResult.auth.user?.id ?? null,
          action: "tunnel.connected",
          resourceType: "endpoint",
          resourceId: endpoint.id,
          metadata: { sessionId: session.id, localTargetUrl },
        });

        activeTunnel = {
          session,
          socket,
          sendFrame,
          close: closeSocket,
          pending: new Map(),
          closed: false,
        };
        allConnections.add(activeTunnel);
        const existing = activeByEndpoint.get(endpoint.id) ?? [];
        existing.push(activeTunnel);
        activeByEndpoint.set(endpoint.id, existing);

        heartbeatTimer = setInterval(() => {
          if (!closed && socket.writable && !socket.destroyed) {
            sendFrame(0x9, Buffer.from("hb"));
          }
        }, HEARTBEAT_INTERVAL_MS);
        heartbeatTimer.unref?.();

        sendJson({
          type: "ready",
          sessionId: session.id,
          endpointId: endpoint.id,
          localTargetUrl,
        });
        return;
      }

      if (!activeTunnel) {
        sendJson({ type: "error", code: "unauthenticated", error: "Send auth frame first" });
        closeSocket(4001, "Unauthenticated frame");
        return;
      }

      if (msg.type === "ping") {
        touchTunnelSessionHeartbeat(db, activeTunnel.session.id);
        activeTunnel.session.lastHeartbeatAt = new Date().toISOString();
        sendJson({ type: "pong", ts: activeTunnel.session.lastHeartbeatAt });
        return;
      }

      if (msg.type === "deliver_response" && typeof msg.requestId === "string") {
        const pending = activeTunnel.pending.get(msg.requestId);
        if (!pending) {
          return;
        }
        clearTimeout(pending.timer);
        activeTunnel.pending.delete(msg.requestId);
        pending.resolve({
          httpStatus: typeof msg.httpStatus === "number" ? msg.httpStatus : null,
          ok: msg.ok === true,
          latencyMs: typeof msg.latencyMs === "number" ? Math.max(0, Math.round(msg.latencyMs)) : 0,
          responseBody: typeof msg.responseBody === "string" ? msg.responseBody : null,
          errorMessage: typeof msg.errorMessage === "string" ? msg.errorMessage : null,
        });
      }
    };

    const processChunk = (chunk: Buffer) => {
      if (closed || chunk.length === 0) {
        return;
      }
      buffer = buffer.length === 0 ? chunk : Buffer.concat([buffer, chunk]);
      if (buffer.length > MAX_WS_FRAME_BYTES + 14) {
        closeSocket(1009, "Frame too large");
        return;
      }

      while (!closed && buffer.length >= 2) {
        const b0 = buffer[0]!;
        const b1 = buffer[1]!;
        const fin = (b0 & 0x80) !== 0;
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let payloadLen = b1 & 0x7f;
        let offset = 2;

        if (!masked) {
          closeSocket(1002, "Client WebSocket frames must be masked");
          return;
        }

        if (payloadLen === 126) {
          if (buffer.length < offset + 2) return;
          payloadLen = buffer.readUInt16BE(offset);
          offset += 2;
        } else if (payloadLen === 127) {
          if (buffer.length < offset + 8) return;
          const bigLen = buffer.readBigUInt64BE(offset);
          if (bigLen > BigInt(MAX_WS_FRAME_BYTES)) {
            closeSocket(1009, "Frame too large");
            return;
          }
          payloadLen = Number(bigLen);
          offset += 8;
        }

        if (payloadLen > MAX_WS_FRAME_BYTES) {
          closeSocket(1009, "Frame too large");
          return;
        }

        if (buffer.length < offset + 4 + payloadLen) {
          return;
        }

        const maskKey = buffer.subarray(offset, offset + 4);
        offset += 4;
        const payload = Buffer.allocUnsafe(payloadLen);
        for (let i = 0; i < payloadLen; i += 1) {
          payload[i] = buffer[offset + i]! ^ maskKey[i % 4]!;
        }
        buffer = buffer.subarray(offset + payloadLen);

        if (opcode === 0x8) {
          closeSocket(1000, "Client closed tunnel");
          return;
        }
        if (opcode === 0x9) {
          if (activeTunnel) {
            touchTunnelSessionHeartbeat(db, activeTunnel.session.id);
            activeTunnel.session.lastHeartbeatAt = new Date().toISOString();
          }
          sendFrame(0xA, payload);
          continue;
        }
        if (opcode === 0xA) {
          if (activeTunnel) {
            touchTunnelSessionHeartbeat(db, activeTunnel.session.id);
            activeTunnel.session.lastHeartbeatAt = new Date().toISOString();
          }
          continue;
        }

        if (opcode === 0x1 || opcode === 0x2) {
          if (fin) {
            fragmentedChunks = [];
            fragmentedOpcode = null;
            fragmentedBytes = 0;
            if (opcode === 0x1) {
              handleTextMessage(payload.toString("utf8"));
            }
          } else {
            if (payload.length > MAX_WS_FRAME_BYTES) {
              closeSocket(1009, "Frame too large");
              return;
            }
            fragmentedOpcode = opcode;
            fragmentedChunks = [payload];
            fragmentedBytes = payload.length;
          }
          continue;
        }

        if (opcode === 0x0 && fragmentedOpcode !== null) {
          fragmentedBytes += payload.length;
          if (fragmentedBytes > MAX_WS_FRAME_BYTES) {
            fragmentedChunks = [];
            fragmentedOpcode = null;
            fragmentedBytes = 0;
            closeSocket(1009, "Frame too large");
            return;
          }
          fragmentedChunks.push(payload);
          if (fin) {
            const combined = Buffer.concat(fragmentedChunks);
            const resolvedOp = fragmentedOpcode;
            fragmentedChunks = [];
            fragmentedOpcode = null;
            fragmentedBytes = 0;
            if (resolvedOp === 0x1) {
              handleTextMessage(combined.toString("utf8"));
            }
          }
        }
      }
    };

    socket.on("data", processChunk);
    socket.on("close", () => cleanupConnection("Tunnel socket closed"));
    socket.on("error", () => cleanupConnection("Tunnel socket error"));

    if (head && head.length > 0) {
      processChunk(head);
    }
  }

  return {
    attach(server: UpgradeCapableServer): void {
      server.on("upgrade", handleUpgrade);
    },

    detach(server: UpgradeCapableServer): void {
      server.off?.("upgrade", handleUpgrade);
    },

    getActiveCount(endpointId: string): number {
      const list = activeByEndpoint.get(endpointId);
      return list ? list.filter((item) => !item.closed).length : 0;
    },

    listActiveSessions(workspaceId: string): TunnelSessionRecord[] {
      const fromMemory: TunnelSessionRecord[] = [];
      for (const conn of allConnections) {
        if (!conn.closed && conn.session.workspaceId === workspaceId) {
          fromMemory.push({ ...conn.session });
        }
      }
      if (fromMemory.length > 0) {
        return fromMemory.sort((a, b) => b.connectedAt.localeCompare(a.connectedAt));
      }
      return listActiveTunnelSessionsForWorkspace(db, workspaceId);
    },

    async deliverViaTunnel(
      endpointId: string,
      event: WebhookEventRecord,
      deliverOptions?: TunnelDeliveryOptions,
    ): Promise<TunnelDeliveryResult> {
      const candidates = (activeByEndpoint.get(endpointId) ?? []).filter(
        (item) => !item.closed && !item.socket.destroyed,
      );
      const active = candidates[candidates.length - 1];
      if (!active) {
        throw new TunnelUnavailableError(
          `No active CLI tunnel connected for endpoint ${endpointId}. Run "node src/cli.ts listen ${endpointId} --to <localUrl>" first.`,
        );
      }

      const countRow = db
        .prepare("SELECT COUNT(*) AS count FROM delivery_attempts WHERE event_id = ?")
        .get(event.id) as { count: number } | undefined;
      const attemptNumber = Number(countRow?.count ?? 0) + 1;
      const triggerSource = deliverOptions?.triggerSource ?? "tunnel_replay";
      const timeoutMs = deliverOptions?.timeoutMs ?? defaultTimeoutMs;
      const headers = buildOutboundHeaders(event.headers, event.id, attemptNumber);
      const requestId = `treq_${randomUUID().replace(/-/g, "").slice(0, 14)}`;

      const outcome = await new Promise<{
        httpStatus: number | null;
        ok: boolean;
        latencyMs: number;
        responseBody: string | null;
        errorMessage: string | null;
      }>((resolve) => {
        const timer = setTimeout(() => {
          active.pending.delete(requestId);
          resolve({
            httpStatus: null,
            ok: false,
            latencyMs: timeoutMs,
            responseBody: null,
            errorMessage: `CLI tunnel timed out after ${timeoutMs}ms`,
          });
        }, timeoutMs);
        timer.unref?.();

        active.pending.set(requestId, { requestId, resolve, timer });
        active.sendFrame(
          0x1,
          Buffer.from(
            JSON.stringify({
              type: "deliver_request",
              requestId,
              eventId: event.id,
              endpointId,
              provider: event.provider,
              eventType: event.eventType,
              headers,
              rawBody: event.rawBody,
              attemptNumber,
            }),
            "utf8",
          ),
        );
      });

      const attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      const createdAt = new Date().toISOString();
      const nextStatus = outcome.ok ? "delivered" : "failed";

      db.prepare(
        `INSERT INTO delivery_attempts (
          id, event_id, delivery_channel, target_url, trigger_source, http_status, ok, latency_ms, response_body, error_message, created_at
        ) VALUES (?, ?, 'ws_tunnel', ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        attemptId,
        event.id,
        active.session.localTargetUrl,
        triggerSource,
        outcome.httpStatus,
        outcome.ok ? 1 : 0,
        outcome.latencyMs,
        outcome.responseBody,
        outcome.errorMessage,
        createdAt,
      );

      db.prepare("UPDATE webhook_events SET delivery_status = ? WHERE id = ?").run(
        nextStatus,
        event.id,
      );

      if (outcome.ok) {
        db.prepare(
          `UPDATE delivery_jobs
           SET status = 'succeeded', locked_by = NULL, locked_at = NULL, last_error = NULL, updated_at = ?
           WHERE event_id = ? AND status IN ('queued', 'failed_retrying', 'dead_letter')`,
        ).run(createdAt, event.id);
        if (triggerSource === "heal") {
          db.prepare(
            "UPDATE drift_items SET healed_at = ? WHERE latest_event_id = ? AND healed_at IS NULL",
          ).run(createdAt, event.id);
        }
      }

      const attemptRow = db
        .prepare("SELECT * FROM delivery_attempts WHERE id = ?")
        .get(attemptId) as unknown as DeliveryAttemptSqlRow;

      return {
        attempt: mapAttemptRow(attemptRow),
        event: {
          ...event,
          deliveryStatus: nextStatus,
        },
        session: { ...active.session },
      };
    },

    closeAll(): void {
      for (const conn of [...allConnections]) {
        conn.close(1001, "Server shutting down");
      }
      activeByEndpoint.clear();
      allConnections.clear();
    },
  };
}
