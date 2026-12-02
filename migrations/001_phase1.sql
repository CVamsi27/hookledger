-- Phase 1 (v0.2 Hardened Core) PostgreSQL DDL
-- Durable async delivery queue, race-free idempotency, envelope-encrypted secrets, and circuit breaker state.

CREATE TABLE IF NOT EXISTS endpoints (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN ('stripe', 'razorpay', 'lemonsqueezy', 'paddle', 'generic')),
  ingest_key TEXT NOT NULL UNIQUE,
  signing_secret_enc TEXT NOT NULL,
  secondary_signing_secret_enc TEXT,
  secret_rotation_expires_at TIMESTAMPTZ,
  secret_last4 TEXT NOT NULL,
  target_url TEXT NOT NULL,
  snapshot_url TEXT,
  snapshot_auth_token_enc TEXT,
  circuit_state TEXT NOT NULL DEFAULT 'closed' CHECK (circuit_state IN ('closed', 'open', 'half_open')),
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  circuit_opened_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS webhook_events (
  id TEXT PRIMARY KEY,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('stripe', 'razorpay', 'lemonsqueezy', 'paddle', 'generic')),
  provider_event_id TEXT,
  provider_created_at TIMESTAMPTZ,
  event_type TEXT NOT NULL,
  signature_valid BOOLEAN NOT NULL,
  is_duplicate BOOLEAN NOT NULL DEFAULT FALSE,
  customer_email TEXT,
  customer_id TEXT,
  subscription_id TEXT,
  plan_id TEXT,
  billing_status TEXT,
  amount_cents INTEGER,
  currency TEXT,
  headers_json JSONB NOT NULL,
  raw_body TEXT NOT NULL,
  delivery_status TEXT NOT NULL CHECK (
    delivery_status IN (
      'pending',
      'queued',
      'delivered',
      'failed',
      'dead_letter',
      'rejected_signature',
      'duplicate'
    )
  ),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_webhook_events_endpoint_created
  ON webhook_events (endpoint_id, created_at DESC);

-- Race-free atomic idempotency enforcement on verified canonical events
CREATE UNIQUE INDEX IF NOT EXISTS uq_webhook_events_idempotency
  ON webhook_events (endpoint_id, provider_event_id)
  WHERE signature_valid = TRUE AND is_duplicate = FALSE AND provider_event_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS delivery_jobs (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL REFERENCES webhook_events(id) ON DELETE CASCADE,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (
    status IN ('queued', 'processing', 'succeeded', 'failed_retrying', 'dead_letter')
  ),
  attempt_count INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 6,
  next_run_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  locked_by TEXT,
  locked_at TIMESTAMPTZ,
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_delivery_jobs_due
  ON delivery_jobs (status, next_run_at ASC)
  WHERE status IN ('queued', 'failed_retrying');

CREATE TABLE IF NOT EXISTS delivery_attempts (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL REFERENCES webhook_events(id) ON DELETE CASCADE,
  target_url TEXT NOT NULL,
  trigger_source TEXT NOT NULL,
  http_status INTEGER,
  ok BOOLEAN NOT NULL,
  latency_ms INTEGER NOT NULL,
  response_body TEXT,
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_delivery_attempts_event
  ON delivery_attempts (event_id, created_at ASC);

CREATE TABLE IF NOT EXISTS drift_audits (
  id TEXT PRIMARY KEY,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  total_checked INTEGER NOT NULL,
  synced_count INTEGER NOT NULL,
  churn_risk_count INTEGER NOT NULL,
  revenue_leak_count INTEGER NOT NULL,
  plan_mismatch_count INTEGER NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_drift_audits_endpoint
  ON drift_audits (endpoint_id, created_at DESC);

CREATE TABLE IF NOT EXISTS drift_items (
  id TEXT PRIMARY KEY,
  audit_id TEXT NOT NULL REFERENCES drift_audits(id) ON DELETE CASCADE,
  customer_email TEXT,
  customer_id TEXT NOT NULL,
  provider_plan TEXT,
  provider_status TEXT,
  app_plan TEXT,
  app_status TEXT,
  drift_kind TEXT NOT NULL CHECK (
    drift_kind IN ('synced', 'paid_missing_access', 'canceled_retains_access', 'plan_mismatch')
  ),
  latest_event_id TEXT,
  healed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_drift_items_audit
  ON drift_items (audit_id);
