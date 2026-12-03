/**
 * Drop into: app/api/entitlements-snapshot/route.ts (Next.js App Router)
 *
 * Requires:
 *   npm install @supabase/supabase-js
 *   NEXT_PUBLIC_SUPABASE_URL=...
 *   SUPABASE_SERVICE_ROLE_KEY=...
 *   HOOKLEDGER_SNAPSHOT_TOKEN=<matching snapshotAuthToken configured in HookLedger>
 */
import { timingSafeEqual } from "node:crypto";
import { createClient } from "@supabase/supabase-js";
import { NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

interface SubscriptionRow {
  stripe_customer_id: string | null;
  email: string | null;
  plan_id: string | null;
  status: string | null;
}

function verifyBearerToken(authHeader: string | null, expectedToken: string | undefined): boolean {
  if (!expectedToken || expectedToken.length === 0) {
    return false;
  }
  const prefix = "Bearer ";
  if (!authHeader || !authHeader.startsWith(prefix)) {
    return false;
  }
  const actual = Buffer.from(authHeader.slice(prefix.length).trim(), "utf8");
  const expected = Buffer.from(expectedToken, "utf8");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export async function GET(request: Request) {
  if (!verifyBearerToken(request.headers.get("authorization"), process.env.HOOKLEDGER_SNAPSHOT_TOKEN)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!supabaseUrl || !serviceRoleKey) {
    return NextResponse.json({ error: "Supabase environment variables not configured" }, { status: 500 });
  }

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { data, error } = await supabase
    .from("subscriptions")
    .select("stripe_customer_id, email, plan_id, status")
    .not("stripe_customer_id", "is", null);

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }

  const entitlements = ((data ?? []) as SubscriptionRow[])
    .filter((row) => typeof row.stripe_customer_id === "string" && row.stripe_customer_id.trim().length > 0)
    .map((row) => ({
      customerId: row.stripe_customer_id!.trim(),
      customerEmail: row.email ?? null,
      planId: row.plan_id ?? "free",
      status: row.status ?? "free",
    }));

  return NextResponse.json(
    { entitlements },
    {
      status: 200,
      headers: { "Cache-Control": "no-store" },
    },
  );
}
