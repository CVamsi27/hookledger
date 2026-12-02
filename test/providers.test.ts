import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  buildProviderPayload,
  normalizeBillingEvent,
  signPayload,
  verifySignature,
  verifySignatureWithRotation,
} from "../src/server/providers.ts";

describe("providers: HMAC signing & verification", () => {
  it("verifies valid Stripe signature and rejects tampered body, wrong secret, and expired timestamp", () => {
    const secret = "whsec_stripe_test_123";
    const rawBody = JSON.stringify(
      buildProviderPayload("stripe", {
        providerEventId: "evt_1",
        customerId: "cus_1",
        customerEmail: "alice@example.com",
        planId: "pro_monthly",
        amountCents: 4900,
      }),
    );

    const now = 1_750_000_000;
    const signed = signPayload("stripe", rawBody, secret, now);
    const headers = { [signed.headerName]: signed.headerValue };

    const valid = verifySignature("stripe", rawBody, headers, secret, {
      nowSeconds: now + 30,
      toleranceSeconds: 300,
    });
    assert.equal(valid.valid, true);

    const tampered = verifySignature("stripe", `${rawBody} `, headers, secret, {
      nowSeconds: now + 30,
    });
    assert.equal(tampered.valid, false);
    assert.match(tampered.reason ?? "", /Invalid Stripe signature/);

    const wrongSecret = verifySignature("stripe", rawBody, headers, "whsec_wrong", {
      nowSeconds: now + 30,
    });
    assert.equal(wrongSecret.valid, false);

    const expired = verifySignature("stripe", rawBody, headers, secret, {
      nowSeconds: now + 301,
      toleranceSeconds: 300,
    });
    assert.equal(expired.valid, false);
    assert.match(expired.reason ?? "", /expired/i);

    const customToleranceValid = verifySignature("stripe", rawBody, headers, secret, {
      nowSeconds: now + 301,
      toleranceSeconds: 600,
    });
    assert.equal(customToleranceValid.valid, true);
  });

  it("verifies Razorpay signatures and rejects tampered payloads or wrong secrets", () => {
    const secret = "rzp_secret_abc";
    const rawBody = JSON.stringify(buildProviderPayload("razorpay"));
    const signed = signPayload("razorpay", rawBody, secret);

    assert.equal(signed.headerName, "X-Razorpay-Signature");
    assert.equal(
      verifySignature("razorpay", rawBody, { "x-razorpay-signature": signed.headerValue }, secret)
        .valid,
      true,
    );
    assert.equal(
      verifySignature(
        "razorpay",
        rawBody.replace("pro_monthly", "enterprise"),
        { "X-Razorpay-Signature": signed.headerValue },
        secret,
      ).valid,
      false,
    );
    assert.equal(
      verifySignature("razorpay", rawBody, { "X-Razorpay-Signature": signed.headerValue }, "other")
        .valid,
      false,
    );
  });

  it("verifies LemonSqueezy signatures and rejects missing or malformed headers", () => {
    const secret = "ls_secret_xyz";
    const rawBody = JSON.stringify(buildProviderPayload("lemonsqueezy"));
    const signed = signPayload("lemonsqueezy", rawBody, secret);

    assert.equal(signed.headerName, "X-Signature");
    assert.equal(
      verifySignature("lemonsqueezy", rawBody, { "X-Signature": signed.headerValue }, secret).valid,
      true,
    );
    assert.equal(
      verifySignature("lemonsqueezy", rawBody, { "X-Signature": "not-valid-hex" }, secret).valid,
      false,
    );
    assert.equal(verifySignature("lemonsqueezy", rawBody, {}, secret).valid, false);
  });

  it("verifies native Paddle-Signature (ts=...;h1=...) with timestamp tolerance", () => {
    const secret = "pdl_ntfset_secret_123";
    const rawBody = JSON.stringify(buildProviderPayload("paddle"));
    const now = 1_750_000_000;
    const signed = signPayload("paddle", rawBody, secret, now);

    assert.equal(signed.headerName, "Paddle-Signature");
    assert.match(signed.headerValue, /^ts=1750000000;h1=[0-9a-f]{64}$/);

    const valid = verifySignature("paddle", rawBody, { [signed.headerName]: signed.headerValue }, secret, {
      nowSeconds: now + 30,
      toleranceSeconds: 300,
    });
    assert.equal(valid.valid, true);

    const tampered = verifySignature(
      "paddle",
      `${rawBody} `,
      { "paddle-signature": signed.headerValue },
      secret,
      { nowSeconds: now + 30 },
    );
    assert.equal(tampered.valid, false);
    assert.match(tampered.reason ?? "", /Invalid Paddle signature/);

    const expired = verifySignature("paddle", rawBody, { [signed.headerName]: signed.headerValue }, secret, {
      nowSeconds: now + 301,
      toleranceSeconds: 300,
    });
    assert.equal(expired.valid, false);
    assert.match(expired.reason ?? "", /expired/i);

    const missing = verifySignature("paddle", rawBody, {}, secret);
    assert.equal(missing.valid, false);
    assert.match(missing.reason ?? "", /Missing Paddle-Signature/);
  });

  it("verifies Generic signatures via X-HookLedger-Signature", () => {
    const secret = "hl_secret_999";
    const rawBody = JSON.stringify(buildProviderPayload("generic"));
    const signed = signPayload("generic", rawBody, secret);
    assert.equal(signed.headerName, "X-HookLedger-Signature");
    assert.equal(
      verifySignature("generic", rawBody, { [signed.headerName]: signed.headerValue }, secret)
        .valid,
      true,
    );
    assert.equal(
      verifySignature("generic", rawBody, { [signed.headerName]: `sha256=${signed.headerValue}` }, secret)
        .valid,
      true,
    );
    assert.equal(
      verifySignature("generic", rawBody, { [signed.headerName]: "0000" }, secret).valid,
      false,
    );
  });

  it("supports dual-secret overlap verification via verifySignatureWithRotation", () => {
    const oldSecret = "whsec_old_1111";
    const newSecret = "whsec_new_2222";
    const now = 1_750_000_000;
    const rawBody = JSON.stringify(buildProviderPayload("stripe"));

    const oldSigned = signPayload("stripe", rawBody, oldSecret, now);
    const newSigned = signPayload("stripe", rawBody, newSecret, now);
    const futureExpiry = new Date((now + 3600) * 1000).toISOString();
    const pastExpiry = new Date((now - 10) * 1000).toISOString();

    const newMatch = verifySignatureWithRotation(
      "stripe",
      rawBody,
      { [newSigned.headerName]: newSigned.headerValue },
      newSecret,
      oldSecret,
      futureExpiry,
      { nowSeconds: now },
    );
    assert.deepEqual(newMatch, { valid: true, matchedSecret: "primary" });

    const oldMatch = verifySignatureWithRotation(
      "stripe",
      rawBody,
      { [oldSigned.headerName]: oldSigned.headerValue },
      newSecret,
      oldSecret,
      futureExpiry,
      { nowSeconds: now },
    );
    assert.deepEqual(oldMatch, { valid: true, matchedSecret: "secondary" });

    const expiredMatch = verifySignatureWithRotation(
      "stripe",
      rawBody,
      { [oldSigned.headerName]: oldSigned.headerValue },
      newSecret,
      oldSecret,
      pastExpiry,
      { nowSeconds: now },
    );
    assert.equal(expiredMatch.valid, false);
    assert.equal(expiredMatch.matchedSecret, null);
  });
});

describe("providers: billing payload normalization", () => {
  it("normalizes Stripe invoice and cancellation payloads", () => {
    const paid = normalizeBillingEvent("stripe", {
      id: "evt_stripe_paid",
      type: "invoice.paid",
      created: 1_750_000_000,
      data: {
        object: {
          customer: "cus_123",
          customer_email: "maya@northstarlabs.io",
          subscription: "sub_456",
          status: "paid",
          amount_paid: 24000,
          currency: "usd",
          metadata: { plan_id: "team_annual" },
        },
      },
    });
    assert.deepEqual(paid, {
      providerEventId: "evt_stripe_paid",
      providerCreatedAt: "2025-06-15T15:06:40.000Z",
      eventType: "invoice.paid",
      customerEmail: "maya@northstarlabs.io",
      customerId: "cus_123",
      subscriptionId: "sub_456",
      planId: "team_annual",
      billingStatus: "active",
      amountCents: 24000,
      currency: "USD",
    });

    const canceled = normalizeBillingEvent("stripe", {
      id: "evt_stripe_del",
      type: "customer.subscription.deleted",
      data: {
        object: {
          id: "sub_456",
          object: "subscription",
          customer: "cus_123",
          status: "canceled",
          items: { data: [{ price: { lookup_key: "team_annual", unit_amount: 24000, currency: "usd" } }] },
        },
      },
    });
    assert.equal(canceled.billingStatus, "canceled");
    assert.equal(canceled.subscriptionId, "sub_456");
    assert.equal(canceled.planId, "team_annual");
    assert.equal(canceled.providerCreatedAt, null);
  });

  it("normalizes Razorpay, LemonSqueezy, Paddle, and Generic payloads including providerCreatedAt", () => {
    const rzp = normalizeBillingEvent("razorpay", {
      id: "evt_rzp_1",
      event: "subscription.charged",
      created_at: 1_750_000_123,
      payload: {
        subscription: {
          entity: {
            id: "sub_rzp_1",
            customer_id: "cus_rzp_1",
            plan_id: "plan_pro",
            status: "active",
            notes: { customer_email: "dev@india-saas.in", plan_id: "pro_inr" },
          },
        },
        payment: {
          entity: {
            id: "pay_rzp_1",
            amount: 199900,
            currency: "INR",
            email: "dev@india-saas.in",
          },
        },
      },
    });
    assert.equal(rzp.providerEventId, "evt_rzp_1");
    assert.equal(rzp.providerCreatedAt, "2025-06-15T15:08:43.000Z");
    assert.equal(rzp.customerId, "cus_rzp_1");
    assert.equal(rzp.planId, "pro_inr");
    assert.equal(rzp.amountCents, 199900);
    assert.equal(rzp.currency, "INR");
    assert.equal(rzp.billingStatus, "active");

    const ls = normalizeBillingEvent("lemonsqueezy", {
      meta: {
        event_name: "subscription_cancelled",
        webhook_id: "wh_ls_1",
        custom_data: { customer_id: "cus_ls_1", plan_id: "starter" },
      },
      data: {
        id: "sub_ls_1",
        type: "subscriptions",
        attributes: {
          user_email: "founder@indie.app",
          status: "cancelled",
          total: 1900,
          currency: "usd",
          updated_at: "2026-01-10T12:30:00.000Z",
        },
      },
    });
    assert.equal(ls.providerEventId, "wh_ls_1");
    assert.equal(ls.providerCreatedAt, "2026-01-10T12:30:00.000Z");
    assert.equal(ls.customerId, "cus_ls_1");
    assert.equal(ls.customerEmail, "founder@indie.app");
    assert.equal(ls.billingStatus, "canceled");
    assert.equal(ls.currency, "USD");

    const paddle = normalizeBillingEvent(
      "paddle",
      buildProviderPayload("paddle", {
        providerEventId: "evt_pad_1",
        customerId: "cus_pad_1",
        customerEmail: "ops@paddleuser.io",
        planId: "scale_monthly",
        amountCents: 9900,
      }),
    );
    assert.equal(paddle.providerEventId, "evt_pad_1");
    assert.ok(paddle.providerCreatedAt);
    assert.equal(paddle.customerId, "cus_pad_1");
    assert.equal(paddle.planId, "scale_monthly");
    assert.equal(paddle.amountCents, 9900);
    assert.equal(paddle.billingStatus, "active");

    const generic = normalizeBillingEvent(
      "generic",
      buildProviderPayload("generic", {
        providerEventId: "evt_gen_1",
        customerId: "cus_gen_1",
        customerEmail: "eng@acme.dev",
        planId: "team",
        billingStatus: "past_due",
        amountCents: 7900,
      }),
    );
    assert.equal(generic.providerEventId, "evt_gen_1");
    assert.ok(generic.providerCreatedAt);
    assert.equal(generic.customerId, "cus_gen_1");
    assert.equal(generic.billingStatus, "past_due");
  });
});
