import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import path from "node:path";
import type { MiddlewareHandler } from "hono";

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

const RESERVED_PREFIXES = ["/api", "/ingest", "/demo", "/ws"];

function isReservedPath(requestPath: string): boolean {
  return RESERVED_PREFIXES.some(
    (prefix) => requestPath === prefix || requestPath.startsWith(`${prefix}/`),
  );
}

function isWithinDirectory(rootRealPath: string, candidatePath: string): boolean {
  if (!existsSync(candidatePath)) {
    return false;
  }
  const candidateRealPath = realpathSync(candidatePath);
  return (
    candidateRealPath === rootRealPath ||
    candidateRealPath.startsWith(`${rootRealPath}${path.sep}`)
  );
}

export function createStaticMiddleware(
  distDir = path.resolve(import.meta.dirname, "../../dist/client"),
): MiddlewareHandler {
  const resolvedRoot = path.resolve(distDir);

  return async (c, next) => {
    if (c.req.method !== "GET" && c.req.method !== "HEAD") {
      return next();
    }

    const requestPath = c.req.path;
    if (isReservedPath(requestPath)) {
      return next();
    }

    if (!existsSync(resolvedRoot)) {
      return c.text(
        "Client bundle not built. Run `npm run build` or open the Vite dev server on port 4520.",
        404,
      );
    }

    const rootRealPath = realpathSync(resolvedRoot);

    let decodedPath: string;
    try {
      decodedPath = decodeURIComponent(requestPath);
    } catch {
      return c.text("Bad Request", 400);
    }

    const stripped = decodedPath.replace(/^\/+/, "");
    const relativePath = stripped.length > 0 ? stripped : "index.html";
    const candidatePath = path.resolve(resolvedRoot, relativePath);

    if (
      candidatePath !== resolvedRoot &&
      !candidatePath.startsWith(`${resolvedRoot}${path.sep}`)
    ) {
      return c.text("Forbidden", 403);
    }

    if (
      existsSync(candidatePath) &&
      isWithinDirectory(rootRealPath, candidatePath) &&
      statSync(candidatePath).isFile()
    ) {
      const ext = path.extname(candidatePath).toLowerCase();
      const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
      const body = readFileSync(candidatePath);
      const cacheControl =
        relativePath.startsWith("assets/") ? "public, max-age=31536000, immutable" : "no-cache";
      return c.body(body, 200, {
        "Content-Type": contentType,
        "Cache-Control": cacheControl,
      });
    }

    if (path.extname(relativePath).length > 0) {
      return c.text("Not Found", 404);
    }

    const indexPath = path.join(resolvedRoot, "index.html");
    if (!existsSync(indexPath) || !isWithinDirectory(rootRealPath, indexPath)) {
      return c.text("Not Found", 404);
    }

    const html = readFileSync(indexPath);
    return c.body(html, 200, {
      "Content-Type": MIME_TYPES[".html"],
      "Cache-Control": "no-cache",
    });
  };
}
