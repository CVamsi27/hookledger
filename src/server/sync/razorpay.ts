import type { ProviderEntitlement } from "../../shared/types.ts";
import {
  asRecord,
  asString,
  fetchProviderJson,
  normalizeApiBillingStatus,
  resolveMaxPages,
  toIsoTimestamp,
  upsertCustomerEntitlement,
  type SyncClientOptions,
} from "./shared.ts";

const RAZORPAY_SUBSCRIPTIONS_BASE_URL = "https://api.razorpay.com/v1/subscriptions";
const RAZORPAY_PAGE_SIZE = 100;

export type RazorpayCredentials =
  | string
  | {
      keyId: string;
      keySecret: string;
    };

function encodeRazorpayBasicAuth(credentials: RazorpayCredentials): string {
  let keyId = "";
  let keySecret = "";

  if (typeof credentials === "string") {
    const trimmed = credentials.trim();
    const sepIdx = trimmed.indexOf(":");
    if (sepIdx > 0) {
      keyId = trimmed.slice(0, sepIdx).trim();
      keySecret = trimmed.slice(sepIdx + 1).trim();
    }
  } else if (credentials && typeof credentials === "object") {
    keyId = credentials.keyId?.trim() ?? "";
    keySecret = credentials.keySecret?.trim() ?? "";
  }

  if (!keyId || !keySecret) {
    throw new Error('Razorpay credentials must be provided as "keyId:keySecret"');
  }

  return `Basic ${Buffer.from(`${keyId}:${keySecret}`, "utf8").toString("base64")}`;
}

export async function fetchRazorpaySubscriptions(
  credentials: RazorpayCredentials,
  options?: SyncClientOptions,
): Promise<ProviderEntitlement[]> {
  const authHeader = encodeRazorpayBasicAuth(credentials);
  const fetcher = options?.fetcher ?? fetch;
  const maxPages = resolveMaxPages(options?.maxPages);
  const byCustomer = new Map<string, ProviderEntitlement>();

  let skip = 0;

  for (let page = 0; page < maxPages; page += 1) {
    const url = `${RAZORPAY_SUBSCRIPTIONS_BASE_URL}?count=${RAZORPAY_PAGE_SIZE}&skip=${skip}`;
    const json = await fetchProviderJson(
      "Razorpay",
      url,
      {
        Authorization: authHeader,
        Accept: "application/json",
      },
      fetcher,
    );

    const items = Array.isArray(json.items) ? json.items : [];
    for (const rawSub of items) {
      const sub = asRecord(rawSub);
      const notes = asRecord(sub.notes);

      const customerId =
        asString(sub.customer_id) ??
        asString(notes.customer_id) ??
        asString(sub.id);
      if (!customerId) {
        continue;
      }

      const customerEmail =
        asString(notes.customer_email) ??
        asString(notes.email) ??
        asString(sub.customer_email);

      const planId =
        asString(notes.plan_id) ??
        asString(notes.plan) ??
        asString(sub.plan_id);

      const billingStatus = normalizeApiBillingStatus(asString(sub.status));
      const providerUpdatedAt =
        toIsoTimestamp(sub.updated_at) ??
        toIsoTimestamp(sub.ended_at) ??
        toIsoTimestamp(sub.current_start) ??
        toIsoTimestamp(sub.charge_at) ??
        toIsoTimestamp(sub.created_at);

      upsertCustomerEntitlement(byCustomer, {
        customerId,
        customerEmail,
        planId,
        billingStatus,
        providerUpdatedAt,
        latestEventId: null,
      });
    }

    if (items.length < RAZORPAY_PAGE_SIZE) {
      break;
    }
    skip += items.length;
  }

  return Array.from(byCustomer.values());
}
