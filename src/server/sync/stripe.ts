import type { ProviderEntitlement } from "../../shared/types.ts";
import {
  asRecord,
  asString,
  fetchProviderJson,
  firstArrayItem,
  normalizeApiBillingStatus,
  resolveMaxPages,
  toIsoTimestamp,
  upsertCustomerEntitlement,
  type SyncClientOptions,
} from "./shared.ts";

const STRIPE_SUBSCRIPTIONS_BASE_URL =
  "https://api.stripe.com/v1/subscriptions?status=all&limit=100&expand[]=data.customer";

export async function fetchStripeSubscriptions(
  apiKey: string,
  options?: SyncClientOptions,
): Promise<ProviderEntitlement[]> {
  const trimmedKey = apiKey.trim();
  if (!trimmedKey) {
    throw new Error("Stripe API key is required");
  }

  const fetcher = options?.fetcher ?? fetch;
  const maxPages = resolveMaxPages(options?.maxPages);
  const byCustomer = new Map<string, ProviderEntitlement>();

  let startingAfter: string | null = null;

  for (let page = 0; page < maxPages; page += 1) {
    const url = startingAfter
      ? `${STRIPE_SUBSCRIPTIONS_BASE_URL}&starting_after=${encodeURIComponent(startingAfter)}`
      : STRIPE_SUBSCRIPTIONS_BASE_URL;

    const json = await fetchProviderJson(
      "Stripe",
      url,
      {
        Authorization: `Bearer ${trimmedKey}`,
        Accept: "application/json",
      },
      fetcher,
    );

    const rows = Array.isArray(json.data) ? json.data : [];
    let lastSubId: string | null = null;

    for (const rawSub of rows) {
      const sub = asRecord(rawSub);
      const subId = asString(sub.id);
      if (subId) {
        lastSubId = subId;
      }

      const customerObj = asRecord(sub.customer);
      const metadata = asRecord(sub.metadata);
      const customerId =
        asString(sub.customer) ??
        asString(customerObj.id) ??
        asString(metadata.customer_id);
      if (!customerId) {
        continue;
      }

      const customerEmail =
        asString(customerObj.email) ??
        asString(sub.customer_email) ??
        asString(metadata.customer_email);

      const firstItem = firstArrayItem(asRecord(sub.items).data);
      const firstPrice = asRecord(firstItem.price);
      const firstPlan = asRecord(firstItem.plan);
      const subPlan = asRecord(sub.plan);

      const planId =
        asString(metadata.plan_id) ??
        asString(metadata.plan) ??
        asString(firstPrice.lookup_key) ??
        asString(firstPrice.id) ??
        asString(firstPlan.id) ??
        asString(firstPlan.nickname) ??
        asString(subPlan.id) ??
        asString(subPlan.nickname);

      const billingStatus = normalizeApiBillingStatus(asString(sub.status));
      const providerUpdatedAt =
        toIsoTimestamp(sub.updated) ??
        toIsoTimestamp(sub.canceled_at) ??
        toIsoTimestamp(sub.ended_at) ??
        toIsoTimestamp(sub.current_period_start) ??
        toIsoTimestamp(sub.created);

      upsertCustomerEntitlement(byCustomer, {
        customerId,
        customerEmail,
        planId,
        billingStatus,
        providerUpdatedAt,
        latestEventId: null,
      });
    }

    const hasMore = json.has_more === true;
    if (!hasMore || rows.length === 0 || !lastSubId || lastSubId === startingAfter) {
      break;
    }
    startingAfter = lastSubId;
  }

  return Array.from(byCustomer.values());
}
