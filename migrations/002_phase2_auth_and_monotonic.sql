-- Phase 2 (v0.5 Reconciler & Multi-Tenancy) PostgreSQL DDL & Row-Level Security
-- Adds multi-tenant workspaces, magic-link sessions, SHA-256 API keys, audit logs,
-- encrypted provider read-only API keys, drift source_mode, monotonic ordering index,
-- and strict PostgreSQL Row-Level Security (RLS) policies.

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  name TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS workspaces (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  plan_tier TEXT NOT NULL DEFAULT 'free' CHECK (plan_tier IN ('free', 'indie', 'scale')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS workspace_members (
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'member', 'readonly')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, user_id)
);

CREATE TABLE IF NOT EXISTS auth_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_workspace
  ON auth_sessions (workspace_id, expires_at DESC);

CREATE TABLE IF NOT EXISTS auth_magic_links (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_auth_magic_links_email
  ON auth_magic_links (email, created_at DESC);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'member', 'readonly')),
  last_used_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_api_keys_workspace
  ON api_keys (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'api_key', 'system')),
  actor_id TEXT,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_workspace
  ON audit_logs (workspace_id, created_at DESC);

-- Seed deterministic local OSS workspace so legacy/unowned rows can bind cleanly if needed
INSERT INTO workspaces (id, name, slug, plan_tier)
VALUES ('ws_local_default', 'Local OSS Workspace', 'local-oss', 'free')
ON CONFLICT (id) DO NOTHING;

-- Extend endpoints for workspace scoping and optional encrypted provider read-only API keys
ALTER TABLE endpoints
  ADD COLUMN IF NOT EXISTS workspace_id TEXT NOT NULL DEFAULT 'ws_local_default' REFERENCES workspaces(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS provider_api_key_enc TEXT,
  ADD COLUMN IF NOT EXISTS provider_api_key_last4 TEXT;

CREATE INDEX IF NOT EXISTS idx_endpoints_workspace
  ON endpoints (workspace_id, created_at DESC);

-- Ensure webhook_events has provider_created_at and monotonic ordering index
ALTER TABLE webhook_events
  ADD COLUMN IF NOT EXISTS provider_created_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_webhook_events_monotonic
  ON webhook_events (endpoint_id, COALESCE(provider_created_at, created_at) ASC, created_at ASC);

-- Track drift audit reconciliation source mode
ALTER TABLE drift_audits
  ADD COLUMN IF NOT EXISTS source_mode TEXT NOT NULL DEFAULT 'webhook_ledger'
    CHECK (source_mode IN ('webhook_ledger', 'provider_api', 'hybrid'));

-- Row-Level Security (RLS) keyed on current_setting('app.current_workspace_id', true)
ALTER TABLE workspace_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_members FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_workspace_members ON workspace_members;
CREATE POLICY tenant_isolation_workspace_members ON workspace_members
  USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''))
  WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''));

ALTER TABLE auth_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_auth_sessions ON auth_sessions;
CREATE POLICY tenant_isolation_auth_sessions ON auth_sessions
  USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''))
  WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''));

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_api_keys ON api_keys;
CREATE POLICY tenant_isolation_api_keys ON api_keys
  USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''))
  WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''));

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_audit_logs ON audit_logs;
CREATE POLICY tenant_isolation_audit_logs ON audit_logs
  USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''))
  WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''));

ALTER TABLE endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE endpoints FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_endpoints ON endpoints;
CREATE POLICY tenant_isolation_endpoints ON endpoints
  USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''))
  WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''));

ALTER TABLE webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_webhook_events ON webhook_events;
CREATE POLICY tenant_isolation_webhook_events ON webhook_events
  USING (
    EXISTS (
      SELECT 1 FROM endpoints e
      WHERE e.id = webhook_events.endpoint_id
        AND e.workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1 FROM endpoints e
      WHERE e.id = webhook_events.endpoint_id
        AND e.workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')
    )
  );

ALTER TABLE delivery_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery_jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_delivery_jobs ON delivery_jobs;
CREATE POLICY tenant_isolation_delivery_jobs ON delivery_jobs
  USING (
    EXISTS (
      SELECT 1 FROM endpoints e
      WHERE e.id = delivery_jobs.endpoint_id
        AND e.workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1 FROM endpoints e
      WHERE e.id = delivery_jobs.endpoint_id
        AND e.workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')
    )
  );

ALTER TABLE delivery_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery_attempts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_delivery_attempts ON delivery_attempts;
CREATE POLICY tenant_isolation_delivery_attempts ON delivery_attempts
  USING (
    EXISTS (
      SELECT 1
      FROM webhook_events we
      JOIN endpoints e ON e.id = we.endpoint_id
      WHERE we.id = delivery_attempts.event_id
        AND e.workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM webhook_events we
      JOIN endpoints e ON e.id = we.endpoint_id
      WHERE we.id = delivery_attempts.event_id
        AND e.workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')
    )
  );

ALTER TABLE drift_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE drift_audits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_drift_audits ON drift_audits;
CREATE POLICY tenant_isolation_drift_audits ON drift_audits
  USING (
    EXISTS (
      SELECT 1 FROM endpoints e
      WHERE e.id = drift_audits.endpoint_id
        AND e.workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1 FROM endpoints e
      WHERE e.id = drift_audits.endpoint_id
        AND e.workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')
    )
  );

ALTER TABLE drift_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE drift_items FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_drift_items ON drift_items;
CREATE POLICY tenant_isolation_drift_items ON drift_items
  USING (
    EXISTS (
      SELECT 1
      FROM drift_audits da
      JOIN endpoints e ON e.id = da.endpoint_id
      WHERE da.id = drift_items.audit_id
        AND e.workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM drift_audits da
      JOIN endpoints e ON e.id = da.endpoint_id
      WHERE da.id = drift_items.audit_id
        AND e.workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')
    )
  );
