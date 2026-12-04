import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { Context, Hono, MiddlewareHandler } from "hono";
import { resolveMasterKey } from "./crypto.ts";
import type { MasterKeyInput } from "./crypto.ts";
import {
  ensureLocalOssWorkspace,
  mapApiKeyRow,
  writeAuditLog,
} from "./db.ts";
import type {
  ApiKeySqlRow,
  AuthMagicLinkSqlRow,
  AuthSessionSqlRow,
  UserSqlRow,
  WorkspaceSqlRow,
} from "./db.ts";
import {
  WORKSPACE_ROLES,
  type ApiKeyPublicView,
  type AuthMeResponse,
  type AuthUser,
  type AuthWorkspace,
  type WorkspaceRole,
} from "../shared/types.ts";

export type AuthMode = "required" | "none";

export const SESSION_COOKIE_NAME = "hookledger_session";

const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const MAGIC_LINK_TTL_MS = 15 * 60 * 1000;

const ROLE_RANK: Record<WorkspaceRole, number> = {
  readonly: 1,
  member: 2,
  owner: 3,
};

export interface AuthContext {
  authMode: AuthMode;
  authMethod: "session" | "api_key" | "local_oss";
  user: AuthUser | null;
  workspace: AuthWorkspace;
  sessionId?: string | null;
  apiKeyId?: string | null;
}

export interface AuthOptions {
  db: DatabaseSync;
  authMode?: AuthMode;
  masterKey?: MasterKeyInput;
  sessionSecret?: string;
  fetcher?: typeof fetch;
  resendApiKey?: string;
  emailFrom?: string;
  appUrl?: string;
}

export function resolveAuthMode(override?: AuthMode): AuthMode {
  if (override === "required" || override === "none") {
    return override;
  }
  return process.env.HOOKLEDGER_AUTH_MODE === "none" ? "none" : "required";
}

export function isValidWorkspaceRole(value: unknown): value is WorkspaceRole {
  return typeof value === "string" && (WORKSPACE_ROLES as readonly string[]).includes(value);
}

export function hasRequiredRole(actual: WorkspaceRole, required: WorkspaceRole): boolean {
  return ROLE_RANK[actual] >= ROLE_RANK[required];
}

export function hashToken(rawToken: string): string {
  return createHash("sha256").update(rawToken, "utf8").digest("hex");
}

function resolveSessionSigningKey(options: Pick<AuthOptions, "masterKey" | "sessionSecret">): Buffer {
  if (options.sessionSecret && options.sessionSecret.trim().length > 0) {
    return createHash("sha256").update(options.sessionSecret.trim(), "utf8").digest();
  }
  const envSecret = process.env.HOOKLEDGER_SESSION_SECRET;
  if (envSecret && envSecret.trim().length > 0) {
    return createHash("sha256").update(envSecret.trim(), "utf8").digest();
  }
  const master = resolveMasterKey(options.masterKey);
  return createHmac("sha256", master).update("hookledger-session-cookie-v1", "utf8").digest();
}

function safeEqualUtf8(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function createSignedSessionCookieValue(
  sessionId: string,
  rawToken: string,
  signingKey: Buffer,
): string {
  const payload = `${sessionId}.${rawToken}`;
  const sig = createHmac("sha256", signingKey).update(payload, "utf8").digest("hex");
  return `${payload}.${sig}`;
}

export function verifySignedSessionCookieValue(
  cookieValue: string,
  signingKey: Buffer,
): { sessionId: string; rawToken: string } | null {
  const parts = cookieValue.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [sessionId, rawToken, sig] = parts;
  if (!sessionId || !rawToken || !/^[0-9a-f]{64}$/i.test(sig)) {
    return null;
  }
  const payload = `${sessionId}.${rawToken}`;
  const expectedSig = createHmac("sha256", signingKey).update(payload, "utf8").digest("hex");
  if (!safeEqualUtf8(expectedSig, sig.toLowerCase())) {
    return null;
  }
  return { sessionId, rawToken };
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) {
    return result;
  }
  for (const part of cookieHeader.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) {
      continue;
    }
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim();
    const rawVal = trimmed.slice(eqIdx + 1).trim();
    try {
      result[key] = decodeURIComponent(rawVal);
    } catch {
      result[key] = rawVal;
    }
  }
  return result;
}

function isHttpsRequest(c: Context): boolean {
  const forwardedProto = c.req.header("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  if (forwardedProto === "https") {
    return true;
  }
  try {
    return new URL(c.req.url).protocol === "https:";
  } catch {
    return false;
  }
}

function formatSessionSetCookie(cookieValue: string, maxAgeSeconds: number, secure: boolean): string {
  const parts = [
    `${SESSION_COOKIE_NAME}=${cookieValue}`,
    "HttpOnly",
    "SameSite=Lax",
    "Path=/",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

function resolveRequestHost(c: Context): string | null {
  const forwardedHost = c.req.header("x-forwarded-host")?.split(",")[0]?.trim();
  if (forwardedHost) {
    return forwardedHost.toLowerCase();
  }
  const hostHeader = c.req.header("host")?.trim();
  if (hostHeader) {
    return hostHeader.toLowerCase();
  }
  try {
    return new URL(c.req.url).host.toLowerCase();
  } catch {
    return null;
  }
}

function resolvePublicOrigin(c: Context, appUrlOverride?: string): string {
  const explicit = appUrlOverride?.trim() || process.env.HOOKLEDGER_APP_URL?.trim();
  if (explicit) {
    return explicit.replace(/\/+$/, "");
  }
  const proto =
    c.req.header("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase() ||
    (isHttpsRequest(c) ? "https" : "http");
  const host = resolveRequestHost(c);
  if (host) {
    return `${proto}://${host}`;
  }
  return new URL(c.req.url).origin;
}

function checkCsrfOrigin(c: Context): { ok: true } | { ok: false; reason: string } {
  const method = c.req.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return { ok: true };
  }

  const secFetchSite = c.req.header("sec-fetch-site")?.trim().toLowerCase();
  if (secFetchSite === "cross-site") {
    return { ok: false, reason: "Cross-site cookie mutation blocked by CSRF policy" };
  }

  const expectedHost = resolveRequestHost(c);
  const origin = c.req.header("origin")?.trim();
  if (origin !== undefined) {
    if (origin === "null" || origin.length === 0) {
      return { ok: false, reason: "Invalid Origin header on cookie mutation" };
    }
    try {
      const parsed = new URL(origin);
      if (!expectedHost || parsed.host.toLowerCase() !== expectedHost) {
        return { ok: false, reason: "CSRF Origin host mismatch" };
      }
      return { ok: true };
    } catch {
      return { ok: false, reason: "Malformed Origin header on cookie mutation" };
    }
  }

  const referer = c.req.header("referer")?.trim();
  if (referer) {
    try {
      const parsed = new URL(referer);
      if (!expectedHost || parsed.host.toLowerCase() !== expectedHost) {
        return { ok: false, reason: "CSRF Referer host mismatch" };
      }
      return { ok: true };
    } catch {
      return { ok: false, reason: "Malformed Referer header on cookie mutation" };
    }
  }

  return { ok: true };
}

export interface CreateApiKeyInput {
  workspaceId: string;
  createdByUserId?: string | null;
  name: string;
  role?: WorkspaceRole;
}

export function createApiKeyRecord(
  db: DatabaseSync,
  input: CreateApiKeyInput,
): { apiKey: ApiKeyPublicView; plaintextKey: string } {
  const id = `key_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
  const plaintextKey = `hl_key_${randomBytes(24).toString("hex")}`;
  const keyPrefix = plaintextKey.slice(0, 14);
  const keyHash = hashToken(plaintextKey);
  const role: WorkspaceRole = input.role ?? "member";
  const createdAt = new Date().toISOString();

  db.prepare(
    `INSERT INTO api_keys (
      id, workspace_id, created_by_user_id, name, key_prefix, key_hash, role, last_used_at, revoked_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
  ).run(
    id,
    input.workspaceId,
    input.createdByUserId ?? null,
    input.name,
    keyPrefix,
    keyHash,
    role,
    createdAt,
  );

  const row = db.prepare("SELECT * FROM api_keys WHERE id = ?").get(id) as ApiKeySqlRow | undefined;
  if (!row) {
    throw new Error("Failed to persist API key");
  }

  return {
    apiKey: mapApiKeyRow(row),
    plaintextKey,
  };
}

export function revokeApiKey(
  db: DatabaseSync,
  keyId: string,
  workspaceId: string,
): boolean {
  const nowIso = new Date().toISOString();
  const result = db
    .prepare(
      `UPDATE api_keys
       SET revoked_at = ?
       WHERE id = ? AND workspace_id = ? AND revoked_at IS NULL`,
    )
    .run(nowIso, keyId, workspaceId);
  return Number(result.changes) === 1;
}

export function authenticateBearerApiKey(
  db: DatabaseSync,
  rawBearerToken: string,
  authMode: AuthMode = resolveAuthMode(),
): AuthContext | null {
  if (!rawBearerToken.startsWith("hl_key_")) {
    return null;
  }

  const keyHash = hashToken(rawBearerToken);
  const keyRow = db
    .prepare("SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL LIMIT 1")
    .get(keyHash) as ApiKeySqlRow | undefined;
  if (!keyRow) {
    return null;
  }

  const wsRow = db
    .prepare("SELECT * FROM workspaces WHERE id = ?")
    .get(keyRow.workspace_id) as WorkspaceSqlRow | undefined;
  if (!wsRow) {
    return null;
  }

  db.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").run(
    new Date().toISOString(),
    keyRow.id,
  );

  const role: WorkspaceRole = isValidWorkspaceRole(keyRow.role) ? keyRow.role : "member";

  return {
    authMode,
    authMethod: "api_key",
    user: null,
    workspace: {
      id: wsRow.id,
      name: wsRow.name,
      slug: wsRow.slug,
      role,
    },
    apiKeyId: keyRow.id,
  };
}

function authenticateSessionCookie(
  db: DatabaseSync,
  cookieHeader: string | undefined,
  signingKey: Buffer,
  authMode: AuthMode,
): AuthContext | null {
  const cookies = parseCookies(cookieHeader);
  const rawCookie = cookies[SESSION_COOKIE_NAME];
  if (!rawCookie) {
    return null;
  }

  const verified = verifySignedSessionCookieValue(rawCookie, signingKey);
  if (!verified) {
    return null;
  }

  const tokenHash = hashToken(verified.rawToken);
  const sessionRow = db
    .prepare(
      `SELECT * FROM auth_sessions
       WHERE id = ? AND token_hash = ? AND revoked_at IS NULL
       LIMIT 1`,
    )
    .get(verified.sessionId, tokenHash) as AuthSessionSqlRow | undefined;

  if (!sessionRow) {
    return null;
  }

  const expiresMs = Date.parse(sessionRow.expires_at);
  if (Number.isNaN(expiresMs) || expiresMs <= Date.now()) {
    return null;
  }

  const membership = db
    .prepare(
      `SELECT wm.role AS role,
              u.id AS user_id, u.email AS user_email, u.name AS user_name,
              w.id AS ws_id, w.name AS ws_name, w.slug AS ws_slug
       FROM workspace_members wm
       JOIN users u ON u.id = wm.user_id
       JOIN workspaces w ON w.id = wm.workspace_id
       WHERE wm.workspace_id = ? AND wm.user_id = ?
       LIMIT 1`,
    )
    .get(sessionRow.workspace_id, sessionRow.user_id) as
    | {
        role: string;
        user_id: string;
        user_email: string;
        user_name: string | null;
        ws_id: string;
        ws_name: string;
        ws_slug: string;
      }
    | undefined;

  if (!membership) {
    return null;
  }

  const role: WorkspaceRole = isValidWorkspaceRole(membership.role) ? membership.role : "readonly";

  return {
    authMode,
    authMethod: "session",
    user: {
      id: membership.user_id,
      email: membership.user_email,
      name: membership.user_name,
    },
    workspace: {
      id: membership.ws_id,
      name: membership.ws_name,
      slug: membership.ws_slug,
      role,
    },
    sessionId: sessionRow.id,
  };
}

function buildWorkspaceSlug(email: string): string {
  const local = email.split("@")[0] ?? "workspace";
  const cleaned = local
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 24);
  const prefix = cleaned || "workspace";
  return `${prefix}-${randomBytes(4).toString("hex")}`;
}

export function createAuthService(options: AuthOptions) {
  const { db } = options;
  const authMode = resolveAuthMode(options.authMode);
  const signingKey = resolveSessionSigningKey(options);

  function resolveContext(c: Context): AuthContext | null {
    if (authMode === "none") {
      const oss = ensureLocalOssWorkspace(db);
      return {
        authMode: "none",
        authMethod: "local_oss",
        user: oss.user,
        workspace: oss.workspace,
      };
    }

    const authHeader = c.req.header("authorization");
    if (authHeader !== undefined) {
      const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
      if (!match) {
        return null;
      }
      return authenticateBearerApiKey(db, match[1].trim(), authMode);
    }

    return authenticateSessionCookie(db, c.req.header("cookie"), signingKey, authMode);
  }

  function requireAuth(minRole: WorkspaceRole = "readonly"): MiddlewareHandler {
    return async (c, next) => {
      const auth = resolveContext(c);
      if (!auth) {
        return c.json({ error: "Authentication required" }, 401);
      }

      if (auth.authMethod === "session") {
        const csrf = checkCsrfOrigin(c);
        if (!csrf.ok) {
          return c.json({ error: csrf.reason }, 403);
        }
      }

      if (!hasRequiredRole(auth.workspace.role, minRole)) {
        return c.json(
          { error: `Insufficient workspace role: requires ${minRole}` },
          403,
        );
      }

      c.set("auth", auth);
      await next();
    };
  }

  function getAuth(c: Context): AuthContext {
    const auth = c.get("auth") as AuthContext | undefined;
    if (!auth) {
      throw new Error("Auth context missing on request");
    }
    return auth;
  }

  function mountAuthRoutes(app: Hono): void {
    app.post("/api/auth/request-link", async (c) => {
      let body: Record<string, unknown>;
      try {
        const raw = await c.req.text();
        const parsed = raw.trim() ? (JSON.parse(raw) as unknown) : {};
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return c.json({ error: "Invalid JSON body" }, 400);
        }
        body = parsed as Record<string, unknown>;
      } catch {
        return c.json({ error: "Invalid JSON body" }, 400);
      }

      const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return c.json({ error: "A valid email address is required" }, 400);
      }

      const rawToken = `ml_${randomBytes(24).toString("hex")}`;
      const tokenHash = hashToken(rawToken);
      const id = `ml_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
      const createdAt = new Date().toISOString();
      const expiresAt = new Date(Date.now() + MAGIC_LINK_TTL_MS).toISOString();

      db.prepare(
        `INSERT INTO auth_magic_links (
          id, email, token_hash, workspace_id, expires_at, consumed_at, created_at
        ) VALUES (?, ?, ?, NULL, ?, NULL, ?)`,
      ).run(id, email, tokenHash, expiresAt, createdAt);

      const resendApiKey =
        options.resendApiKey?.trim() || process.env.RESEND_API_KEY?.trim() || "";
      let emailDelivered = false;
      if (resendApiKey) {
        const fetcher = options.fetcher ?? fetch;
        const emailFrom =
          options.emailFrom?.trim() ||
          process.env.HOOKLEDGER_EMAIL_FROM?.trim() ||
          "HookLedger <auth@hookledger.dev>";
        const origin = resolvePublicOrigin(c, options.appUrl);
        const magicLinkUrl = `${origin}/?magicToken=${encodeURIComponent(rawToken)}`;
        try {
          const mailRes = await fetcher("https://api.resend.com/emails", {
            method: "POST",
            headers: {
              Authorization: `Bearer ${resendApiKey}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              from: emailFrom,
              to: [email],
              subject: "Sign in to HookLedger",
              text: `Sign in to HookLedger:\n\n${magicLinkUrl}\n\nVerification token: ${rawToken}\nExpires: ${expiresAt}`,
              html: `<p>Sign in to <strong>HookLedger</strong>:</p><p><a href="${magicLinkUrl}">Complete Sign-In</a></p><p>Or paste token: <code>${rawToken}</code></p><p>Expires at ${expiresAt}.</p>`,
            }),
            signal: AbortSignal.timeout(10_000),
          });
          emailDelivered = mailRes.ok;
        } catch {
          emailDelivered = false;
        }
      }

      const isProd = process.env.NODE_ENV === "production";
      return c.json({
        ok: true,
        email,
        expiresAt,
        emailDelivered,
        ...(isProd ? {} : { devToken: rawToken }),
      });
    });

    async function handleVerify(c: Context, rawTokenInput: string | null, workspaceName?: string) {
      const token = rawTokenInput?.trim() ?? "";
      if (!token) {
        return c.json({ error: "Magic link token is required" }, 400);
      }

      const tokenHash = hashToken(token);
      const nowIso = new Date().toISOString();
      const nowMs = Date.now();

      let sessionResult: {
        cookieValue: string;
        user: AuthUser;
        workspace: AuthWorkspace;
      } | null = null;
      let failureStatus: 401 = 401;
      let failureError = "Invalid magic link token";

      db.exec("BEGIN IMMEDIATE");
      try {
        const linkRow = db
          .prepare("SELECT * FROM auth_magic_links WHERE token_hash = ? LIMIT 1")
          .get(tokenHash) as AuthMagicLinkSqlRow | undefined;

        if (!linkRow) {
          failureError = "Invalid magic link token";
        } else if (linkRow.consumed_at !== null) {
          failureError = "Magic link token has already been used";
        } else if (Number.isNaN(Date.parse(linkRow.expires_at)) || Date.parse(linkRow.expires_at) <= nowMs) {
          failureError = "Magic link token has expired";
        } else {
          const consumeRes = db
            .prepare(
              `UPDATE auth_magic_links
               SET consumed_at = ?
               WHERE id = ? AND consumed_at IS NULL`,
            )
            .run(nowIso, linkRow.id);

          if (Number(consumeRes.changes) !== 1) {
            failureError = "Magic link token has already been used";
          } else {
            let userRow = db
              .prepare("SELECT * FROM users WHERE email = ? LIMIT 1")
              .get(linkRow.email) as UserSqlRow | undefined;

            if (!userRow) {
              const userId = `usr_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
              const defaultName = linkRow.email.split("@")[0] || "User";
              db.prepare(
                "INSERT INTO users (id, email, name, created_at) VALUES (?, ?, ?, ?)",
              ).run(userId, linkRow.email, defaultName, nowIso);
              userRow = {
                id: userId,
                email: linkRow.email,
                name: defaultName,
                created_at: nowIso,
              };
            }

            let membership = db
              .prepare(
                `SELECT wm.role AS role, w.id AS ws_id, w.name AS ws_name, w.slug AS ws_slug
                 FROM workspace_members wm
                 JOIN workspaces w ON w.id = wm.workspace_id
                 WHERE wm.user_id = ?
                 ORDER BY CASE WHEN w.id = ? THEN 0 ELSE 1 END, wm.created_at ASC
                 LIMIT 1`,
              )
              .get(userRow.id, linkRow.workspace_id ?? "") as
              | { role: string; ws_id: string; ws_name: string; ws_slug: string }
              | undefined;

            if (!membership) {
              const wsId = `ws_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
              const cleanWsName =
                workspaceName && workspaceName.trim().length > 0
                  ? workspaceName.trim()
                  : `${userRow.name ?? "Personal"} Workspace`;
              const slug = buildWorkspaceSlug(userRow.email);

              db.prepare(
                `INSERT INTO workspaces (id, name, slug, plan_tier, created_at)
                 VALUES (?, ?, ?, 'free', ?)`,
              ).run(wsId, cleanWsName, slug, nowIso);

              db.prepare(
                `INSERT INTO workspace_members (workspace_id, user_id, role, created_at)
                 VALUES (?, ?, 'owner', ?)`,
              ).run(wsId, userRow.id, nowIso);

              membership = {
                role: "owner",
                ws_id: wsId,
                ws_name: cleanWsName,
                ws_slug: slug,
              };
            }

            const sessionId = `ses_${randomUUID().replace(/-/g, "").slice(0, 14)}`;
            const rawSessionToken = randomBytes(24).toString("hex");
            const sessionTokenHash = hashToken(rawSessionToken);
            const sessionExpiresAt = new Date(
              nowMs + SESSION_TTL_SECONDS * 1000,
            ).toISOString();

            db.prepare(
              `INSERT INTO auth_sessions (
                id, user_id, workspace_id, token_hash, expires_at, revoked_at, created_at
              ) VALUES (?, ?, ?, ?, ?, NULL, ?)`,
            ).run(
              sessionId,
              userRow.id,
              membership.ws_id,
              sessionTokenHash,
              sessionExpiresAt,
              nowIso,
            );

            writeAuditLog(db, {
              workspaceId: membership.ws_id,
              actorType: "user",
              actorId: userRow.id,
              action: "auth.login",
              resourceType: "auth_session",
              resourceId: sessionId,
              metadata: { method: "magic_link" },
              createdAt: nowIso,
            });

            const role: WorkspaceRole = isValidWorkspaceRole(membership.role)
              ? membership.role
              : "owner";

            sessionResult = {
              cookieValue: createSignedSessionCookieValue(
                sessionId,
                rawSessionToken,
                signingKey,
              ),
              user: {
                id: userRow.id,
                email: userRow.email,
                name: userRow.name,
              },
              workspace: {
                id: membership.ws_id,
                name: membership.ws_name,
                slug: membership.ws_slug,
                role,
              },
            };
          }
        }

        db.exec("COMMIT");
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }

      if (!sessionResult) {
        return c.json({ error: failureError }, failureStatus);
      }

      c.header(
        "Set-Cookie",
        formatSessionSetCookie(
          sessionResult.cookieValue,
          SESSION_TTL_SECONDS,
          isHttpsRequest(c),
        ),
      );

      const accept = c.req.header("accept") ?? "";
      if (
        c.req.method === "GET" &&
        accept.includes("text/html") &&
        !accept.includes("application/json")
      ) {
        return c.redirect("/", 302);
      }

      return c.json({
        ok: true,
        authenticated: true,
        user: sessionResult.user,
        workspace: sessionResult.workspace,
      });
    }

    app.get("/api/auth/verify", async (c) => {
      const token = c.req.query("token") ?? null;
      return handleVerify(c, token);
    });

    app.post("/api/auth/verify", async (c) => {
      let body: Record<string, unknown> = {};
      try {
        const raw = await c.req.text();
        if (raw.trim()) {
          const parsed = JSON.parse(raw) as unknown;
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            return c.json({ error: "Invalid JSON body" }, 400);
          }
          body = parsed as Record<string, unknown>;
        }
      } catch {
        return c.json({ error: "Invalid JSON body" }, 400);
      }

      const token =
        typeof body.token === "string"
          ? body.token
          : (c.req.query("token") ?? null);
      const workspaceName =
        typeof body.workspaceName === "string" ? body.workspaceName : undefined;
      return handleVerify(c, token, workspaceName);
    });

    app.get("/api/auth/me", (c) => {
      const auth = resolveContext(c);
      if (!auth) {
        const body: AuthMeResponse & { error: string } = {
          authenticated: false,
          authMode,
          authMethod: null,
          user: null,
          workspace: null,
          error: "Authentication required",
        };
        return c.json(body, 401);
      }

      const body: AuthMeResponse = {
        authenticated: true,
        authMode: auth.authMode,
        authMethod: auth.authMethod,
        user: auth.user,
        workspace: auth.workspace,
      };
      return c.json(body);
    });

    app.post("/api/auth/logout", (c) => {
      const auth = resolveContext(c);
      if (auth?.authMethod === "session") {
        const csrf = checkCsrfOrigin(c);
        if (!csrf.ok) {
          return c.json({ error: csrf.reason }, 403);
        }
        if (auth.sessionId) {
          db.prepare("UPDATE auth_sessions SET revoked_at = ? WHERE id = ?").run(
            new Date().toISOString(),
            auth.sessionId,
          );
        }
      }

      c.header(
        "Set-Cookie",
        formatSessionSetCookie("", 0, isHttpsRequest(c)),
      );
      return c.json({ ok: true });
    });
  }

  return {
    authMode,
    resolveContext,
    requireAuth,
    getAuth,
    mountAuthRoutes,
  };
}
