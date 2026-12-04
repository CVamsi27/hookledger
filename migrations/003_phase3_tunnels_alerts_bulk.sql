-- Phase 3 / v1.0 PostgreSQL DDL & Row-Level Security
-- Adds WebSocket CLI tunnel sessions, drift/DLQ alert channels & deliveries,
-- scheduled drift audits, delivery_channel tracking on delivery_attempts,
-- and strict PostgreSQL Row-Level Security (RLS) policies.

ALTER TABLE delivery_attempts
  ADD COLUMN IF NOT EXISTS delivery_channel TEXT NOT NULL DEFAULT 'http'
    CHECK (delivery_channel IN ('http', 'ws_tunnel'));

CREATE TABLE IF NOT EXISTS tunnel_sessions (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  api_key_id TEXT,
  local_target_url TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('connected', 'disconnected')),
  connected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  disconnected_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_tunnel_sessions_workspace
  ON tunnel_sessions (workspace_id, connected_at DESC);

CREATE INDEX IF NOT EXISTS idx_tunnel_sessions_endpoint
  ON tunnel_sessions (endpoint_id, status);

CREATE TABLE IF NOT EXISTS alert_channels (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('slack', 'discord', 'webhook', 'email')),
  label TEXT NOT NULL,
  target_enc TEXT NOT NULL,
  target_last4 TEXT NOT NULL,
  signing_secret_enc TEXT,
  enabled BOOLEAN NOT NULL DEFAULT true,
  notify_on_drift BOOLEAN NOT NULL DEFAULT true,
  notify_on_dlq BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_alert_channels_workspace
  ON alert_channels (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS alert_deliveries (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  channel_id TEXT NOT NULL REFERENCES alert_channels(id) ON DELETE CASCADE,
  endpoint_id TEXT,
  event_kind TEXT NOT NULL CHECK (event_kind IN ('drift_detected', 'dead_letter', 'test')),
  status TEXT NOT NULL CHECK (status IN ('sent', 'failed')),
  http_status INTEGER,
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_alert_deliveries_workspace
  ON alert_deliveries (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS drift_schedules (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  endpoint_id TEXT NOT NULL UNIQUE REFERENCES endpoints(id) ON DELETE CASCADE,
  enabled BOOLEAN NOT NULL DEFAULT true,
  interval_minutes INTEGER NOT NULL DEFAULT 1440 CHECK (interval_minutes >= 5),
  source_mode TEXT NOT NULL DEFAULT 'webhook_ledger'
    CHECK (source_mode IN ('webhook_ledger', 'provider_api', 'hybrid')),
  last_run_at TIMESTAMPTZ,
  next_run_at TIMESTAMPTZ NOT NULL,
  last_audit_id TEXT,
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_drift_schedules_workspace
  ON drift_schedules (workspace_id);

CREATE INDEX IF NOT EXISTS idx_drift_schedules_due
  ON drift_schedules (enabled, next_run_at ASC);

ALTER TABLE tunnel_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tunnel_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_tunnel_sessions ON tunnel_sessions;
CREATE POLICY tenant_isolation_tunnel_sessions ON tunnel_sessions
  USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''))
  WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''));

ALTER TABLE alert_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_channels FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_alert_channels ON alert_channels;
CREATE POLICY tenant_isolation_alert_channels ON alert_channels
  USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''))
  WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''));

ALTER TABLE alert_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_deliveries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_alert_deliveries ON alert_deliveries;
CREATE POLICY tenant_isolation_alert_deliveries ON alert_deliveries
  USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''))
  WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''));

ALTER TABLE drift_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE drift_schedules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_drift_schedules ON drift_schedules;
CREATE POLICY tenant_isolation_drift_schedules ON drift_schedules
  USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''))
  WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), ''));
