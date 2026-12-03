/**
 * Framework-agnostic Web Fetch handler for LemonSqueezy entitlement snapshots.
 * Works directly inside Hono, Cloudflare Workers, Remix loaders, or SvelteKit +server.ts.
 *
 * Example (Hono):
 *   app.get("/api/entitlements-snapshot", (c) =>
 *     handleEntitlementsSnapshot(c.req.raw, c.env.HOOKLEDGER_SNAPSHOT_TOKEN, async () => {
 *       return db.selectFrom("customers").select(["lemonCustomerId", "email", "planSlug", "status"]).execute();
 *     }),
 *   );
 */

export interface LemonCustomerRow {
  lemonCustomerId: string | number;
  email?: string | null;
  planSlug?: string | null;
  status?: string | null;
}

function timingSafeEqualUtf8(actualValue: string, expectedValue: string): boolean {
  const encoder = new TextEncoder();
  const actual = encoder.encode(actualValue);
  const expected = encoder.encode(expectedValue);
  if (actual.length !== expected.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < actual.length; i += 1) {
    diff |= actual[i]! ^ expected[i]!;
  }
  return diff === 0;
}

function isAuthorized(request: Request, expectedToken: string | undefined): boolean {
  if (!expectedToken || expectedToken.length === 0) {
    return false;
  }
  const authHeader = request.headers.get("authorization");
  const prefix = "Bearer ";
  if (!authHeader || !authHeader.startsWith(prefix)) {
    return false;
  }
  const supplied = authHeader.slice(prefix.length).trim();
  return timingSafeEqualUtf8(supplied, expectedToken);
}

export async function handleEntitlementsSnapshot(
  request: Request,
  expectedToken: string | undefined,
  loadCustomers: () => Promise<LemonCustomerRow[]>,
): Promise<Response> {
  if (!isAuthorized(request, expectedToken)) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }

  const rows = await loadCustomers();
  const entitlements = rows
    .map((row) => ({
      customerId: String(row.lemonCustomerId ?? "").trim(),
      customerEmail: row.email ?? null,
      planId: row.planSlug ?? "free",
      status: row.status ?? "free",
    }))
    .filter((entry) => entry.customerId.length > 0);

  return Response.json(
    { entitlements },
    {
      status: 200,
      headers: { "Cache-Control": "no-store" },
    },
  );
}
