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

const LEMONSQUEEZY_SUBSCRIPTIONS_URL =
  "https://api.lemonsqueezy.com/v1/subscriptions?page[size]=100&page[number]=1";

export async function fetchLemonSqueezySubscriptions(
  apiKey: string,
  options?: SyncClientOptions,
): Promise<ProviderEntitlement[]> {
  const trimmedKey = apiKey.trim();
  if (!trimmedKey) {
    throw new Error("LemonSqueezy API key is required");
  }

  const fetcher = options?.fetcher ?? fetch;
  const maxPages = resolveMaxPages(options?.maxPages);
  const byCustomer = new Map<string, ProviderEntitlement>();

  let nextUrl: string | null = LEMONSQUEEZY_SUBSCRIPTIONS_URL;
  const visitedUrls = new Set<string>();

  for (let page = 0; page < maxPages && nextUrl; page += 1) {
    if (visitedUrls.has(nextUrl)) {
      break;
    }
    visitedUrls.add(nextUrl);

    const json = await fetchProviderJson(
      "LemonSqueezy",
      nextUrl,
      {
        Authorization: `Bearer ${trimmedKey}`,
        Accept: "application/vnd.api+json",
      },
      fetcher,
    );

    const rows = Array.isArray(json.data) ? json.data : [];
    for (const rawSub of rows) {
      const sub = asRecord(rawSub);
      const attrs = asRecord(sub.attributes);
      const customData = asRecord(attrs.custom_data);

      const customerId =
        asString(customData.customer_id) ??
        asString(attrs.customer_id) ??
        asString(sub.id);
      if (!customerId) {
        continue;
      }

      const customerEmail =
        asString(attrs.user_email) ??
        asString(attrs.customer_email) ??
        asString(customData.customer_email);

      const planId =
        asString(customData.plan_id) ??
        asString(attrs.variant_name) ??
        asString(attrs.variant_id) ??
        asString(attrs.product_name);

      const billingStatus = normalizeApiBillingStatus(asString(attrs.status));
      const providerUpdatedAt =
        toIsoTimestamp(attrs.updated_at) ??
        toIsoTimestamp(attrs.created_at);

      upsertCustomerEntitlement(byCustomer, {
        customerId,
        customerEmail,
        planId,
        billingStatus,
        providerUpdatedAt,
        latestEventId: null,
      });
    }

    const links = asRecord(json.links);
    const candidateNext = asString(links.next);
    if (!candidateNext) {
      nextUrl = null;
      continue;
    }

    try {
      const resolvedNext: URL = new URL(candidateNext, nextUrl);
      if (resolvedNext.origin !== "https://api.lemonsqueezy.com") {
        nextUrl = null;
      } else {
        nextUrl = resolvedNext.toString();
      }
    } catch {
      nextUrl = null;
    }
  }

  return Array.from(byCustomer.values());
}
