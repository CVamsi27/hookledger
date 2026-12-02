import type { Provider, ProviderEntitlement } from "../../shared/types.ts";
import { fetchLemonSqueezySubscriptions } from "./lemonsqueezy.ts";
import { fetchRazorpaySubscriptions } from "./razorpay.ts";
import {
  ProviderApiError,
  UnsupportedProviderSyncError,
  type SyncClientOptions,
} from "./shared.ts";
import { fetchStripeSubscriptions } from "./stripe.ts";

export {
  fetchLemonSqueezySubscriptions,
  fetchRazorpaySubscriptions,
  fetchStripeSubscriptions,
  ProviderApiError,
  UnsupportedProviderSyncError,
};
export type { RazorpayCredentials } from "./razorpay.ts";
export type { SyncClientOptions } from "./shared.ts";

export async function fetchProviderSubscriptions(
  provider: Provider,
  apiKey: string,
  options?: SyncClientOptions,
): Promise<ProviderEntitlement[]> {
  switch (provider) {
    case "stripe":
      return fetchStripeSubscriptions(apiKey, options);
    case "razorpay":
      return fetchRazorpaySubscriptions(apiKey, options);
    case "lemonsqueezy":
      return fetchLemonSqueezySubscriptions(apiKey, options);
    case "paddle":
    case "generic":
      throw new UnsupportedProviderSyncError(provider);
  }
}
