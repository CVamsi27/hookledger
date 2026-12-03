/**
 * Drop into an Express + Prisma backend and mount via:
 *   app.use(entitlementsSnapshotRouter);
 *
 * Requires:
 *   HOOKLEDGER_SNAPSHOT_TOKEN=<matching snapshotAuthToken configured in HookLedger>
 */
import { timingSafeEqual } from "node:crypto";
import { PrismaClient } from "@prisma/client";
import { Router, type Request, type Response } from "express";

const prisma = new PrismaClient();
export const entitlementsSnapshotRouter = Router();

function verifyBearerToken(authHeader: string | undefined, expectedToken: string | undefined): boolean {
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

entitlementsSnapshotRouter.get("/api/entitlements-snapshot", async (req: Request, res: Response) => {
  if (!verifyBearerToken(req.header("authorization"), process.env.HOOKLEDGER_SNAPSHOT_TOKEN)) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }

  try {
    const subscriptions = await prisma.subscription.findMany({
      where: {
        razorpayCustomerId: { not: null },
      },
      select: {
        razorpayCustomerId: true,
        planId: true,
        status: true,
        user: {
          select: { email: true },
        },
      },
    });

    const entitlements = subscriptions
      .filter((sub) => typeof sub.razorpayCustomerId === "string" && sub.razorpayCustomerId.trim().length > 0)
      .map((sub) => ({
        customerId: sub.razorpayCustomerId!.trim(),
        customerEmail: sub.user?.email ?? null,
        planId: sub.planId ?? "free",
        status: sub.status ?? "free",
      }));

    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({ entitlements });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Database query failed";
    res.status(500).json({ error: message });
  }
});
