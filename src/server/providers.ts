import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import type { NormalizedBillingEvent, Provider } from "../shared/types.ts";

export interface SignedHeader {
  headerName: string;
  headerValue: string;
}

export interface VerifySignatureOptions {
  toleranceSeconds?: number;
  nowSeconds?: number;
}

export interface VerifySignatureResult {
  valid: boolean;
  reason?: string;
}

export interface VerifySignatureWithRotationResult extends VerifySignatureResult {
  matchedSecret: "primary" | "secondary" | null;
}

type JsonRecord = Record<string, unknown>;

function asRecord(value: unknown): JsonRecord {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as JsonRecord;
  }
  return {};
}

function asString(value: unknown): string | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return String(value);
  }
  return null;
}

function asInteger(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return Math.round(value);
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Number(value.trim());
    if (Number.isFinite(parsed)) {
      return Math.round(parsed);
    }
  }
  return null;
}

function toIsoTimestamp(value: unknown): string | null {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    const ms = value > 1e12 ? value : value * 1000;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) {
      return null;
    }
    if (/^\d+(\.\d+)?$/.test(trimmed)) {
      const numeric = Number(trimmed);
      if (Number.isFinite(numeric) && numeric > 0) {
        const ms = numeric > 1e12 ? numeric : numeric * 1000;
        const d = new Date(ms);
        return Number.isNaN(d.getTime()) ? null : d.toISOString();
      }
      return null;
    }
    const d = new Date(trimmed);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  return null;
}

function firstArrayItem(value: unknown): JsonRecord {
  if (Array.isArray(value) && value.length > 0) {
    return asRecord(value[0]);
  }
  return {};
}

function hmacSha256Hex(payload: string, secret: string): string {
  return createHmac("sha256", secret).update(payload, "utf8").digest("hex");
}

function safeHexEqual(expectedHex: string, candidateHex: string): boolean {
  const normalizedExpected = expectedHex.trim().toLowerCase();
  const normalizedCandidate = candidateHex.trim().toLowerCase();

  if (!/^[0-9a-f]+$/.test(normalizedCandidate)) {
    return false;
  }

  const expectedBuf = Buffer.from(normalizedExpected, "utf8");
  const candidateBuf = Buffer.from(normalizedCandidate, "utf8");
  if (expectedBuf.length !== candidateBuf.length) {
    return false;
  }

  return timingSafeEqual(expectedBuf, candidateBuf);
}

function getHeader(
  headers: Record<string, string | string[] | undefined>,
  targetName: string,
): string | null {
  const lowerTarget = targetName.toLowerCase();
  for (const [key, rawValue] of Object.entries(headers)) {
    if (key.toLowerCase() !== lowerTarget || rawValue === undefined) {
      continue;
    }
    if (Array.isArray(rawValue)) {
      return rawValue[0] ?? null;
    }
    return rawValue;
  }
  return null;
}

export function signPayload(
  provider: Provider,
  rawBody: string,
  secret: string,
  timestamp?: number,
): SignedHeader {
  switch (provider) {
    case "stripe": {
      const ts = timestamp ?? Math.floor(Date.now() / 1000);
      const digest = hmacSha256Hex(`${ts}.${rawBody}`, secret);
      return {
        headerName: "Stripe-Signature",
        headerValue: `t=${ts},v1=${digest}`,
      };
    }
    case "razorpay":
      return {
        headerName: "X-Razorpay-Signature",
        headerValue: hmacSha256Hex(rawBody, secret),
      };
    case "lemonsqueezy":
      return {
        headerName: "X-Signature",
        headerValue: hmacSha256Hex(rawBody, secret),
      };
    case "paddle": {
      const ts = timestamp ?? Math.floor(Date.now() / 1000);
      const digest = hmacSha256Hex(`${ts}:${rawBody}`, secret);
      return {
        headerName: "Paddle-Signature",
        headerValue: `ts=${ts};h1=${digest}`,
      };
    }
    case "generic":
      return {
        headerName: "X-HookLedger-Signature",
        headerValue: hmacSha256Hex(rawBody, secret),
      };
  }
}

function parseKeyValueSignatureHeader(
  headerValue: string,
  delimiter: string,
  tsKey: string,
  sigKey: string,
): {
  timestamp: number | null;
  signatures: string[];
} {
  let timestamp: number | null = null;
  const signatures: string[] = [];

  for (const part of headerValue.split(delimiter)) {
    const trimmed = part.trim();
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim();
    const value = trimmed.slice(eqIdx + 1).trim();
    if (key === tsKey && /^\d+$/.test(value)) {
      const parsed = Number(value);
      if (Number.isSafeInteger(parsed)) {
        timestamp = parsed;
      }
    } else if (key === sigKey && value.length > 0) {
      signatures.push(value);
    }
  }

  return { timestamp, signatures };
}

export function verifySignature(
  provider: Provider,
  rawBody: string,
  headers: Record<string, string | string[] | undefined>,
  secret: string,
  options?: VerifySignatureOptions,
): VerifySignatureResult {
  if (!secret) {
    return { valid: false, reason: "Missing endpoint signing secret" };
  }

  if (provider === "stripe") {
    const header = getHeader(headers, "stripe-signature");
    if (!header) {
      return { valid: false, reason: "Missing Stripe-Signature header" };
    }

    const { timestamp, signatures } = parseKeyValueSignatureHeader(header, ",", "t", "v1");
    if (timestamp === null || signatures.length === 0) {
      return { valid: false, reason: "Malformed Stripe-Signature header" };
    }

    const toleranceSeconds = options?.toleranceSeconds ?? 300;
    const nowSeconds = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
    if (nowSeconds - timestamp > toleranceSeconds) {
      return { valid: false, reason: "Stripe signature timestamp expired" };
    }
    if (timestamp - nowSeconds > toleranceSeconds) {
      return { valid: false, reason: "Stripe signature timestamp outside tolerance" };
    }

    const expected = hmacSha256Hex(`${timestamp}.${rawBody}`, secret);
    const matched = signatures.some((sig) => safeHexEqual(expected, sig));
    return matched ? { valid: true } : { valid: false, reason: "Invalid Stripe signature" };
  }

  if (provider === "paddle") {
    const header = getHeader(headers, "paddle-signature");
    if (!header) {
      return { valid: false, reason: "Missing Paddle-Signature header" };
    }

    const { timestamp, signatures } = parseKeyValueSignatureHeader(header, ";", "ts", "h1");
    if (timestamp === null || signatures.length === 0) {
      return { valid: false, reason: "Malformed Paddle-Signature header" };
    }

    const toleranceSeconds = options?.toleranceSeconds ?? 300;
    const nowSeconds = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
    if (nowSeconds - timestamp > toleranceSeconds) {
      return { valid: false, reason: "Paddle signature timestamp expired" };
    }
    if (timestamp - nowSeconds > toleranceSeconds) {
      return { valid: false, reason: "Paddle signature timestamp outside tolerance" };
    }

    const expected = hmacSha256Hex(`${timestamp}:${rawBody}`, secret);
    const matched = signatures.some((sig) => safeHexEqual(expected, sig));
    return matched ? { valid: true } : { valid: false, reason: "Invalid Paddle signature" };
  }

  if (provider === "razorpay") {
    const header = getHeader(headers, "x-razorpay-signature");
    if (!header) {
      return { valid: false, reason: "Missing X-Razorpay-Signature header" };
    }
    const expected = hmacSha256Hex(rawBody, secret);
    return safeHexEqual(expected, header)
      ? { valid: true }
      : { valid: false, reason: "Invalid X-Razorpay-Signature" };
  }

  if (provider === "lemonsqueezy") {
    const header = getHeader(headers, "x-signature");
    if (!header) {
      return { valid: false, reason: "Missing X-Signature header" };
    }
    const expected = hmacSha256Hex(rawBody, secret);
    return safeHexEqual(expected, header)
      ? { valid: true }
      : { valid: false, reason: "Invalid X-Signature" };
  }

  const header = getHeader(headers, "x-hookledger-signature");
  if (!header) {
    return { valid: false, reason: "Missing X-HookLedger-Signature header" };
  }
  const normalizedHeader = header.startsWith("sha256=") ? header.slice(7) : header;
  const expected = hmacSha256Hex(rawBody, secret);
  return safeHexEqual(expected, normalizedHeader)
    ? { valid: true }
    : { valid: false, reason: "Invalid X-HookLedger-Signature" };
}

export function verifySignatureWithRotation(
  provider: Provider,
  rawBody: string,
  headers: Record<string, string | string[] | undefined>,
  primarySecret: string,
  secondarySecret?: string | null,
  secondaryExpiresAt?: string | null,
  options?: VerifySignatureOptions,
): VerifySignatureWithRotationResult {
  const primaryResult = verifySignature(provider, rawBody, headers, primarySecret, options);
  if (primaryResult.valid) {
    return { valid: true, matchedSecret: "primary" };
  }

  if (secondarySecret) {
    const nowMs =
      options?.nowSeconds !== undefined ? options.nowSeconds * 1000 : Date.now();
    let isSecondaryActive = true;
    if (secondaryExpiresAt) {
      const expiresMs = Date.parse(secondaryExpiresAt);
      if (Number.isNaN(expiresMs) || expiresMs <= nowMs) {
        isSecondaryActive = false;
      }
    }

    if (isSecondaryActive) {
      const secondaryResult = verifySignature(
        provider,
        rawBody,
        headers,
        secondarySecret,
        options,
      );
      if (secondaryResult.valid) {
        return { valid: true, matchedSecret: "secondary" };
      }
    }
  }

  return {
    valid: false,
    matchedSecret: null,
    reason: primaryResult.reason,
  };
}

function normalizeBillingStatus(rawStatus: string | null, eventType: string): string | null {
  const lowerEvent = eventType.toLowerCase();
  const lowerStatus = rawStatus?.toLowerCase() ?? null;

  if (
    lowerEvent.includes("subscription.deleted") ||
    lowerEvent.includes("subscription.cancelled") ||
    lowerEvent.includes("subscription.canceled") ||
    lowerEvent === "subscription_cancelled" ||
    lowerEvent === "subscription_expired"
  ) {
    return "canceled";
  }

  if (
    lowerEvent.includes("payment_failed") ||
    lowerEvent.includes("payment.failed") ||
    lowerEvent === "subscription.pending"
  ) {
    return "past_due";
  }

  if (lowerStatus === "cancelled") {
    return "canceled";
  }
  if (lowerStatus === "on_trial") {
    return "trialing";
  }
  if (lowerStatus === "expired") {
    return "canceled";
  }
  if (lowerStatus === "paid" || lowerStatus === "captured" || lowerStatus === "completed") {
    return "active";
  }
  if (lowerStatus) {
    return lowerStatus;
  }

  if (
    lowerEvent === "invoice.paid" ||
    lowerEvent === "invoice.payment_succeeded" ||
    lowerEvent === "checkout.session.completed" ||
    lowerEvent === "subscription.activated" ||
    lowerEvent === "subscription.charged" ||
    lowerEvent === "subscription_payment_success" ||
    lowerEvent === "transaction.completed"
  ) {
    return "active";
  }

  return null;
}

function normalizeCurrency(rawCurrency: string | null): string | null {
  return rawCurrency ? rawCurrency.toUpperCase() : null;
}

function normalizeStripe(body: JsonRecord): NormalizedBillingEvent {
  const eventType = asString(body.type) ?? "unknown";
  const data = asRecord(body.data);
  const obj = asRecord(data.object);
  const objMetadata = asRecord(obj.metadata);
  const firstItem = firstArrayItem(asRecord(obj.items).data);
  const firstItemPrice = asRecord(firstItem.price);
  const firstItemPlan = asRecord(firstItem.plan);
  const firstLine = firstArrayItem(asRecord(obj.lines).data);
  const firstLinePrice = asRecord(firstLine.price);
  const firstLinePlan = asRecord(firstLine.plan);
  const objPlan = asRecord(obj.plan);
  const customerObj = asRecord(obj.customer);
  const subObj = asRecord(obj.subscription);
  const customerDetails = asRecord(obj.customer_details);
  const billingDetails = asRecord(obj.billing_details);
  const parentSubDetails = asRecord(asRecord(obj.parent).subscription_details);

  const customerId =
    asString(obj.customer) ??
    asString(customerObj.id) ??
    (asString(obj.object) === "customer" ? asString(obj.id) : null) ??
    asString(objMetadata.customer_id);

  const customerEmail =
    asString(obj.customer_email) ??
    asString(obj.receipt_email) ??
    asString(customerDetails.email) ??
    asString(billingDetails.email) ??
    asString(objMetadata.customer_email) ??
    asString(obj.email);

  const subscriptionId =
    asString(obj.subscription) ??
    asString(subObj.id) ??
    (asString(obj.object) === "subscription" ? asString(obj.id) : null) ??
    asString(parentSubDetails.subscription) ??
    asString(objMetadata.subscription_id);

  const planId =
    asString(objMetadata.plan_id) ??
    asString(objMetadata.plan) ??
    asString(firstItemPrice.lookup_key) ??
    asString(firstItemPrice.id) ??
    asString(firstItemPlan.id) ??
    asString(firstItemPlan.nickname) ??
    asString(firstLinePrice.lookup_key) ??
    asString(firstLinePrice.id) ??
    asString(firstLinePlan.id) ??
    asString(firstLinePlan.nickname) ??
    asString(objPlan.id) ??
    asString(objPlan.nickname);

  const amountCents =
    asInteger(obj.amount_paid) ??
    asInteger(obj.amount_due) ??
    asInteger(obj.amount_total) ??
    asInteger(obj.amount) ??
    asInteger(firstItemPrice.unit_amount) ??
    asInteger(objPlan.amount);

  const currency = normalizeCurrency(
    asString(obj.currency) ?? asString(firstItemPrice.currency) ?? asString(firstLinePrice.currency),
  );

  const billingStatus = normalizeBillingStatus(asString(obj.status), eventType);
  const providerCreatedAt = toIsoTimestamp(body.created);

  return {
    providerEventId: asString(body.id),
    providerCreatedAt,
    eventType,
    customerEmail,
    customerId,
    subscriptionId,
    planId,
    billingStatus,
    amountCents,
    currency,
  };
}

function normalizeRazorpay(body: JsonRecord): NormalizedBillingEvent {
  const eventType = asString(body.event) ?? asString(body.type) ?? "unknown";
  const payload = asRecord(body.payload);
  const sub = asRecord(asRecord(payload.subscription).entity);
  const pay = asRecord(asRecord(payload.payment).entity);
  const inv = asRecord(asRecord(payload.invoice).entity);
  const subNotes = asRecord(sub.notes);
  const payNotes = asRecord(pay.notes);
  const invNotes = asRecord(inv.notes);
  const invCustomerDetails = asRecord(inv.customer_details);

  const customerId =
    asString(sub.customer_id) ??
    asString(inv.customer_id) ??
    asString(pay.customer_id) ??
    asString(subNotes.customer_id) ??
    asString(payNotes.customer_id);

  const customerEmail =
    asString(pay.email) ??
    asString(invCustomerDetails.email) ??
    asString(subNotes.customer_email) ??
    asString(subNotes.email) ??
    asString(payNotes.customer_email) ??
    asString(payNotes.email);

  const subscriptionId =
    asString(sub.id) ?? asString(inv.subscription_id) ?? asString(pay.subscription_id);

  const planId =
    asString(subNotes.plan_id) ??
    asString(invNotes.plan_id) ??
    asString(payNotes.plan_id) ??
    asString(sub.plan_id);

  const amountCents =
    asInteger(pay.amount) ?? asInteger(inv.amount_paid) ?? asInteger(inv.amount);

  const currency = normalizeCurrency(asString(pay.currency) ?? asString(inv.currency));
  const billingStatus = normalizeBillingStatus(asString(sub.status) ?? asString(pay.status), eventType);
  const providerCreatedAt =
    toIsoTimestamp(body.created_at) ??
    toIsoTimestamp(pay.created_at) ??
    toIsoTimestamp(sub.created_at);

  return {
    providerEventId: asString(body.id) ?? asString(body.event_id) ?? asString(pay.id),
    providerCreatedAt,
    eventType,
    customerEmail,
    customerId,
    subscriptionId,
    planId,
    billingStatus,
    amountCents,
    currency,
  };
}

function normalizeLemonSqueezy(body: JsonRecord): NormalizedBillingEvent {
  const meta = asRecord(body.meta);
  const customData = asRecord(meta.custom_data);
  const data = asRecord(body.data);
  const attrs = asRecord(data.attributes);
  const firstSubItem = asRecord(attrs.first_subscription_item);

  const eventType = asString(meta.event_name) ?? asString(body.event_name) ?? "unknown";
  const customerId = asString(customData.customer_id) ?? asString(attrs.customer_id);
  const customerEmail =
    asString(attrs.user_email) ??
    asString(attrs.customer_email) ??
    asString(customData.customer_email);

  const subscriptionId =
    asString(attrs.subscription_id) ??
    (asString(data.type) === "subscriptions" ? asString(data.id) : null);

  const planId =
    asString(customData.plan_id) ??
    asString(attrs.variant_name) ??
    asString(attrs.variant_id) ??
    asString(attrs.product_name);

  const amountCents =
    asInteger(attrs.total) ?? asInteger(attrs.subtotal) ?? asInteger(firstSubItem.price);

  const currency = normalizeCurrency(asString(attrs.currency));
  const billingStatus = normalizeBillingStatus(asString(attrs.status), eventType);
  const providerCreatedAt =
    toIsoTimestamp(customData.created_at) ??
    toIsoTimestamp(customData.timestamp) ??
    toIsoTimestamp(attrs.updated_at) ??
    toIsoTimestamp(attrs.created_at) ??
    toIsoTimestamp(meta.created_at) ??
    toIsoTimestamp(meta.timestamp);

  return {
    providerEventId: asString(meta.webhook_id) ?? asString(body.id) ?? asString(data.id),
    providerCreatedAt,
    eventType,
    customerEmail,
    customerId,
    subscriptionId,
    planId,
    billingStatus,
    amountCents,
    currency,
  };
}

function normalizePaddle(body: JsonRecord): NormalizedBillingEvent {
  const eventType = asString(body.event_type) ?? asString(body.alert_name) ?? "unknown";
  const data = asRecord(body.data);
  const customData = asRecord(data.custom_data);
  const firstItem = firstArrayItem(data.items);
  const firstPrice = asRecord(firstItem.price);
  const firstUnitPrice = asRecord(firstPrice.unit_price);
  const firstProduct = asRecord(firstItem.product);
  const totals = asRecord(asRecord(data.details).totals);

  const customerId = asString(data.customer_id) ?? asString(customData.customer_id);
  const customerEmail =
    asString(customData.customer_email) ?? asString(data.customer_email) ?? asString(body.email);

  const subscriptionId =
    asString(data.subscription_id) ??
    (eventType.startsWith("subscription.") ? asString(data.id) : null);

  const planId =
    asString(customData.plan_id) ??
    asString(firstPrice.name) ??
    asString(firstPrice.id) ??
    asString(firstProduct.name);

  const amountCents = asInteger(totals.total) ?? asInteger(firstUnitPrice.amount);
  const currency = normalizeCurrency(
    asString(data.currency_code) ?? asString(firstUnitPrice.currency_code),
  );
  const billingStatus = normalizeBillingStatus(asString(data.status), eventType);
  const providerCreatedAt =
    toIsoTimestamp(body.occurred_at) ??
    toIsoTimestamp(data.occurred_at) ??
    toIsoTimestamp(data.created_at);

  return {
    providerEventId: asString(body.event_id) ?? asString(body.id),
    providerCreatedAt,
    eventType,
    customerEmail,
    customerId,
    subscriptionId,
    planId,
    billingStatus,
    amountCents,
    currency,
  };
}

function normalizeGeneric(body: JsonRecord): NormalizedBillingEvent {
  const data = asRecord(body.data);
  const eventType =
    asString(body.event_type) ??
    asString(body.eventType) ??
    asString(body.type) ??
    asString(body.event) ??
    "unknown";

  const customerId =
    asString(body.customer_id) ??
    asString(body.customerId) ??
    asString(data.customer_id) ??
    asString(data.customerId);

  const customerEmail =
    asString(body.customer_email) ??
    asString(body.customerEmail) ??
    asString(body.email) ??
    asString(data.customer_email) ??
    asString(data.customerEmail);

  const subscriptionId =
    asString(body.subscription_id) ??
    asString(body.subscriptionId) ??
    asString(data.subscription_id) ??
    asString(data.subscriptionId);

  const planId =
    asString(body.plan_id) ??
    asString(body.planId) ??
    asString(body.plan) ??
    asString(data.plan_id) ??
    asString(data.planId);

  const amountCents =
    asInteger(body.amount_cents) ??
    asInteger(body.amountCents) ??
    asInteger(body.amount) ??
    asInteger(data.amount_cents) ??
    asInteger(data.amountCents);

  const currency = normalizeCurrency(asString(body.currency) ?? asString(data.currency));
  const rawStatus =
    asString(body.billing_status) ??
    asString(body.billingStatus) ??
    asString(body.status) ??
    asString(data.status);
  const billingStatus = normalizeBillingStatus(rawStatus, eventType);
  const providerCreatedAt =
    toIsoTimestamp(body.created_at) ??
    toIsoTimestamp(body.createdAt) ??
    toIsoTimestamp(body.timestamp) ??
    toIsoTimestamp(body.occurred_at) ??
    toIsoTimestamp(body.occurredAt) ??
    toIsoTimestamp(data.created_at) ??
    toIsoTimestamp(data.createdAt) ??
    toIsoTimestamp(data.timestamp);

  return {
    providerEventId:
      asString(body.id) ?? asString(body.event_id) ?? asString(body.eventId),
    providerCreatedAt,
    eventType,
    customerEmail,
    customerId,
    subscriptionId,
    planId,
    billingStatus,
    amountCents,
    currency,
  };
}

export function normalizeBillingEvent(
  provider: Provider,
  parsedBody: unknown,
): NormalizedBillingEvent {
  const body = asRecord(parsedBody);
  switch (provider) {
    case "stripe":
      return normalizeStripe(body);
    case "razorpay":
      return normalizeRazorpay(body);
    case "lemonsqueezy":
      return normalizeLemonSqueezy(body);
    case "paddle":
      return normalizePaddle(body);
    case "generic":
      return normalizeGeneric(body);
  }
}

export interface TestPayloadInput {
  providerEventId?: string;
  eventType?: string;
  customerId?: string;
  customerEmail?: string;
  subscriptionId?: string;
  planId?: string;
  billingStatus?: string;
  amountCents?: number;
  currency?: string;
  createdAt?: number | string;
}

export function buildProviderPayload(
  provider: Provider,
  input?: TestPayloadInput,
): Record<string, unknown> {
  const uid = randomUUID().slice(0, 8);
  const providerEventId = input?.providerEventId ?? `evt_test_${uid}`;
  const customerId = input?.customerId ?? `cus_test_${uid}`;
  const customerEmail = input?.customerEmail ?? `billing-${uid}@example.com`;
  const subscriptionId = input?.subscriptionId ?? `sub_test_${uid}`;
  const planId = input?.planId ?? "pro_monthly";
  const billingStatus = input?.billingStatus ?? "active";
  const amountCents = input?.amountCents ?? 4900;
  const currency = (input?.currency ?? "USD").toLowerCase();
  const resolvedDate =
    input?.createdAt !== undefined
      ? new Date(
          typeof input.createdAt === "number"
            ? input.createdAt > 1e12
              ? input.createdAt
              : input.createdAt * 1000
            : input.createdAt,
        )
      : new Date();
  const nowSec = Math.floor(resolvedDate.getTime() / 1000);
  const nowIso = new Date(nowSec * 1000).toISOString();

  switch (provider) {
    case "stripe": {
      const eventType =
        input?.eventType ??
        (billingStatus === "canceled" ? "customer.subscription.deleted" : "invoice.paid");
      return {
        id: providerEventId,
        object: "event",
        created: nowSec,
        type: eventType,
        data: {
          object: {
            id: eventType.startsWith("invoice.") ? `in_${uid}` : subscriptionId,
            object: eventType.startsWith("invoice.") ? "invoice" : "subscription",
            customer: customerId,
            customer_email: customerEmail,
            subscription: subscriptionId,
            status: billingStatus === "active" && eventType.startsWith("invoice.") ? "paid" : billingStatus,
            amount_paid: billingStatus === "canceled" ? 0 : amountCents,
            currency,
            metadata: {
              plan_id: planId,
              customer_email: customerEmail,
            },
            lines: {
              data: [
                {
                  price: {
                    id: `price_${planId}`,
                    lookup_key: planId,
                    unit_amount: amountCents,
                    currency,
                  },
                },
              ],
            },
          },
        },
      };
    }
    case "razorpay": {
      const eventType =
        input?.eventType ??
        (billingStatus === "canceled" ? "subscription.cancelled" : "subscription.charged");
      return {
        id: providerEventId,
        event: eventType,
        created_at: nowSec,
        payload: {
          subscription: {
            entity: {
              id: subscriptionId,
              customer_id: customerId,
              plan_id: planId,
              status: billingStatus === "canceled" ? "cancelled" : billingStatus,
              notes: {
                customer_email: customerEmail,
                plan_id: planId,
              },
            },
          },
          payment: {
            entity: {
              id: `pay_${uid}`,
              amount: amountCents,
              currency: currency.toUpperCase(),
              email: customerEmail,
              status: billingStatus === "canceled" ? "refunded" : "captured",
            },
          },
        },
      };
    }
    case "lemonsqueezy": {
      const eventType =
        input?.eventType ??
        (billingStatus === "canceled" ? "subscription_cancelled" : "subscription_payment_success");
      return {
        meta: {
          event_name: eventType,
          webhook_id: providerEventId,
          custom_data: {
            customer_id: customerId,
            plan_id: planId,
          },
        },
        data: {
          id: subscriptionId,
          type: "subscriptions",
          attributes: {
            customer_id: customerId,
            user_email: customerEmail,
            variant_name: planId,
            status: billingStatus === "canceled" ? "cancelled" : billingStatus,
            total: amountCents,
            currency: currency.toUpperCase(),
            created_at: nowIso,
          },
        },
      };
    }
    case "paddle": {
      const eventType =
        input?.eventType ??
        (billingStatus === "canceled" ? "subscription.canceled" : "transaction.completed");
      return {
        event_id: providerEventId,
        event_type: eventType,
        occurred_at: nowIso,
        data: {
          id: subscriptionId,
          customer_id: customerId,
          subscription_id: subscriptionId,
          status: billingStatus,
          currency_code: currency.toUpperCase(),
          custom_data: {
            customer_email: customerEmail,
            plan_id: planId,
          },
          details: {
            totals: {
              total: String(amountCents),
            },
          },
          items: [
            {
              price: {
                id: `pri_${planId}`,
                name: planId,
                unit_price: {
                  amount: String(amountCents),
                  currency_code: currency.toUpperCase(),
                },
              },
            },
          ],
        },
      };
    }
    case "generic": {
      const eventType =
        input?.eventType ??
        (billingStatus === "canceled" ? "subscription.canceled" : "invoice.paid");
      return {
        id: providerEventId,
        event_type: eventType,
        created_at: nowIso,
        customer_id: customerId,
        customer_email: customerEmail,
        subscription_id: subscriptionId,
        plan_id: planId,
        billing_status: billingStatus,
        amount_cents: amountCents,
        currency: currency.toUpperCase(),
      };
    }
  }
}
