import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import {
  PROVIDERS,
  type CircuitState,
  type DeliveryAttemptRecord,
  type DeliveryJobRecord,
  type DeliveryJobStatus,
  type DeliveryStatus,
  type DriftAuditRecord,
  type DriftKind,
  type EndpointPublicView,
  type Provider,
  type WebhookEventRecord,
} from "../shared/types.ts";

type ActiveTab = "inbox" | "drift" | "endpoints";

interface OneTimeSecretBanner {
  endpointId: string;
  endpointName: string;
  action: "created" | "rotated";
  plaintextSigningSecret: string;
  secondaryExpiresAt?: string | null;
}

const STATUS_FILTERS: Array<{ value: "all" | DeliveryStatus; label: string }> = [
  { value: "all", label: "All" },
  { value: "queued", label: "Queued" },
  { value: "delivered", label: "Delivered" },
  { value: "failed", label: "Failed" },
  { value: "dead_letter", label: "Dead Letter" },
  { value: "rejected_signature", label: "Rejected Signature" },
  { value: "duplicate", label: "Duplicate" },
];

const DELIVERY_STATUS_LABELS: Record<DeliveryStatus, string> = {
  pending: "Pending",
  queued: "Queued",
  delivered: "Delivered",
  failed: "Failed",
  dead_letter: "Dead Letter",
  rejected_signature: "Rejected Signature",
  duplicate: "Duplicate",
};

const DELIVERY_JOB_LABELS: Record<DeliveryJobStatus, string> = {
  queued: "Queued",
  processing: "Processing",
  succeeded: "Succeeded",
  failed_retrying: "Retrying",
  dead_letter: "Dead Letter (DLQ)",
};

const CIRCUIT_LABELS: Record<CircuitState, string> = {
  closed: "Circuit Closed",
  open: "Circuit Open",
  half_open: "Circuit Half-Open",
};

const DRIFT_LABELS: Record<DriftKind, string> = {
  synced: "Synced",
  paid_missing_access: "Churn Risk",
  canceled_retains_access: "Revenue Leak",
  plan_mismatch: "Plan Mismatch",
};

function formatCurrency(amountCents: number | null, currency: string | null): string {
  if (amountCents === null) {
    return "—";
  }
  const code = (currency ?? "USD").toUpperCase();
  const major = (amountCents / 100).toFixed(2);
  return `${major} ${code}`;
}

function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso;
  }
  return d.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatDateTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso;
  }
  return d.toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function prettyJson(rawBody: string): string {
  try {
    return JSON.stringify(JSON.parse(rawBody), null, 2);
  } catch {
    return rawBody;
  }
}

async function apiJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init);
  const text = await response.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : {};
  } catch {
    parsed = { error: text };
  }
  if (!response.ok) {
    const errMsg =
      parsed &&
      typeof parsed === "object" &&
      "error" in parsed &&
      typeof (parsed as { error: unknown }).error === "string"
        ? (parsed as { error: string }).error
        : `Request failed (${response.status})`;
    throw new Error(errMsg);
  }
  return parsed as T;
}

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("inbox");
  const [endpoints, setEndpoints] = useState<EndpointPublicView[]>([]);
  const [events, setEvents] = useState<WebhookEventRecord[]>([]);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [selectedEventDetail, setSelectedEventDetail] = useState<{
    event: WebhookEventRecord;
    attempts: DeliveryAttemptRecord[];
    deliveryJob: DeliveryJobRecord | null;
  } | null>(null);

  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | DeliveryStatus>("all");
  const [endpointFilter, setEndpointFilter] = useState<string>("all");
  const [localhostUrl, setLocalhostUrl] = useState("http://localhost:3000/webhooks/stripe");

  const [selectedDriftEndpointId, setSelectedDriftEndpointId] = useState<string>("");
  const [latestAudit, setLatestAudit] = useState<DriftAuditRecord | null>(null);

  const [epName, setEpName] = useState("");
  const [epProvider, setEpProvider] = useState<Provider>("stripe");
  const [epTargetUrl, setEpTargetUrl] = useState("");
  const [epSnapshotUrl, setEpSnapshotUrl] = useState("");
  const [epSnapshotToken, setEpSnapshotToken] = useState("");
  const [epSecret, setEpSecret] = useState("");
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, string>>({});
  const [oneTimeSecretBanner, setOneTimeSecretBanner] =
    useState<OneTimeSecretBanner | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [bannerNotice, setBannerNotice] = useState<{
    kind: "info" | "error";
    text: string;
  } | null>(null);

  const loadEndpoints = useCallback(async () => {
    const data = await apiJson<{ endpoints: EndpointPublicView[] }>("/api/endpoints");
    setEndpoints(data.endpoints);
    setSelectedDriftEndpointId((prev) => {
      if (prev && data.endpoints.some((ep) => ep.id === prev)) {
        return prev;
      }
      return data.endpoints[0]?.id ?? "";
    });
    return data.endpoints;
  }, []);

  const loadEvents = useCallback(async () => {
    const params = new URLSearchParams();
    if (endpointFilter !== "all") {
      params.set("endpointId", endpointFilter);
    }
    if (statusFilter !== "all") {
      params.set("status", statusFilter);
    }
    if (searchQuery.trim()) {
      params.set("q", searchQuery.trim());
    }
    const qs = params.toString();
    const data = await apiJson<{ events: WebhookEventRecord[] }>(
      `/api/events${qs ? `?${qs}` : ""}`,
    );
    setEvents(data.events);
    setSelectedEventId((prev) => {
      if (prev && data.events.some((ev) => ev.id === prev)) {
        return prev;
      }
      return data.events[0]?.id ?? null;
    });
    return data.events;
  }, [endpointFilter, searchQuery, statusFilter]);

  const loadEventDetail = useCallback(async (eventId: string | null) => {
    if (!eventId) {
      setSelectedEventDetail(null);
      return;
    }
    try {
      const detail = await apiJson<{
        event: WebhookEventRecord;
        attempts: DeliveryAttemptRecord[];
        deliveryJob: DeliveryJobRecord | null;
      }>(`/api/events/${encodeURIComponent(eventId)}`);
      setSelectedEventDetail(detail);
    } catch {
      setSelectedEventDetail(null);
    }
  }, []);

  const loadDriftAudits = useCallback(async (endpointId: string) => {
    if (!endpointId) {
      setLatestAudit(null);
      return;
    }
    try {
      const data = await apiJson<{ audits: DriftAuditRecord[] }>(
        `/api/endpoints/${encodeURIComponent(endpointId)}/drift-audits`,
      );
      setLatestAudit(data.audits[0] ?? null);
    } catch {
      setLatestAudit(null);
    }
  }, []);

  useEffect(() => {
    loadEndpoints().catch((err) => {
      setBannerNotice({ kind: "error", text: err.message });
    });
  }, [loadEndpoints]);

  useEffect(() => {
    loadEvents().catch((err) => {
      setBannerNotice({ kind: "error", text: err.message });
    });
  }, [loadEvents]);

  useEffect(() => {
    loadEventDetail(selectedEventId);
  }, [loadEventDetail, selectedEventId]);

  useEffect(() => {
    if (selectedDriftEndpointId) {
      loadDriftAudits(selectedDriftEndpointId);
    } else {
      setLatestAudit(null);
    }
  }, [loadDriftAudits, selectedDriftEndpointId]);

  // Poll briefly while any event is actively queued or processing in the background worker.
  useEffect(() => {
    const hasQueuedEvents =
      events.some((ev) => ev.deliveryStatus === "queued") ||
      selectedEventDetail?.deliveryJob?.status === "queued" ||
      selectedEventDetail?.deliveryJob?.status === "processing";

    if (!hasQueuedEvents) {
      return;
    }

    const timer = setTimeout(() => {
      void Promise.all([
        loadEvents(),
        loadEndpoints(),
        selectedEventId ? loadEventDetail(selectedEventId) : Promise.resolve(),
      ]).catch(() => {
        // Ignore transient poll errors.
      });
    }, 600);

    return () => clearTimeout(timer);
  }, [events, loadEndpoints, loadEventDetail, loadEvents, selectedEventDetail, selectedEventId]);

  const handleCopy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(key);
      setTimeout(() => {
        setCopiedId((current) => (current === key ? null : current));
      }, 1500);
    } catch {
      setBannerNotice({ kind: "error", text: "Clipboard copy failed in this browser context." });
    }
  };

  const handleSeedDemo = async () => {
    setBusyKey("demo");
    setBannerNotice(null);
    try {
      const result = await apiJson<{
        endpoint: EndpointPublicView;
        events: WebhookEventRecord[];
        driftAudit: DriftAuditRecord;
      }>("/api/demo/seed", { method: "POST" });

      await loadEndpoints();
      setEndpointFilter("all");
      setStatusFilter("all");
      setSearchQuery("");
      setSelectedDriftEndpointId(result.endpoint.id);
      setLatestAudit(result.driftAudit);

      const refreshedEvents = await apiJson<{ events: WebhookEventRecord[] }>("/api/events");
      setEvents(refreshedEvents.events);
      const firstFailed = refreshedEvents.events.find(
        (ev) => ev.endpointId === result.endpoint.id && ev.deliveryStatus === "failed",
      );
      setSelectedEventId(firstFailed?.id ?? refreshedEvents.events[0]?.id ?? null);

      const driftedCount =
        result.driftAudit.churnRiskCount +
        result.driftAudit.revenueLeakCount +
        result.driftAudit.planMismatchCount;

      setBannerNotice({
        kind: "info",
        text: `Loaded "${result.endpoint.name}": ${result.events.length} webhooks ingested, ${driftedCount} drifted customer entitlements detected.`,
      });
    } catch (err) {
      setBannerNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleReplay = async (
    eventId: string,
    opts: { targetUrl?: string; triggerSource: string },
  ) => {
    setBusyKey(`replay:${eventId}`);
    setBannerNotice(null);
    try {
      const res = await apiJson<{
        ok: boolean;
        event: WebhookEventRecord;
        attempt: DeliveryAttemptRecord;
      }>(`/api/events/${encodeURIComponent(eventId)}/replay`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(opts),
      });

      await Promise.all([loadEvents(), loadEndpoints(), loadEventDetail(eventId)]);
      setBannerNotice({
        kind: res.ok ? "info" : "error",
        text: res.ok
          ? `Replayed ${eventId} to ${res.attempt.targetUrl} (HTTP ${res.attempt.httpStatus}, ${res.attempt.latencyMs}ms).`
          : `Replay to ${res.attempt.targetUrl} failed (${res.attempt.errorMessage ?? `HTTP ${res.attempt.httpStatus}`}).`,
      });
    } catch (err) {
      setBannerNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleRunDriftAudit = async (endpointId: string) => {
    if (!endpointId) {
      return;
    }
    setBusyKey("audit");
    setBannerNotice(null);
    try {
      const data = await apiJson<{ audit: DriftAuditRecord }>(
        `/api/endpoints/${encodeURIComponent(endpointId)}/drift-audit`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({}),
        },
      );
      setLatestAudit(data.audit);
      const totalDrift =
        data.audit.churnRiskCount +
        data.audit.revenueLeakCount +
        data.audit.planMismatchCount;
      setBannerNotice({
        kind: "info",
        text: `Drift audit complete: ${data.audit.syncedCount}/${data.audit.totalChecked} synced, ${totalDrift} drifted.`,
      });
    } catch (err) {
      setBannerNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleReplayAndHeal = async (endpointId: string, eventId: string) => {
    setBusyKey(`heal:${eventId}`);
    setBannerNotice(null);
    try {
      const replayRes = await apiJson<{
        ok: boolean;
        attempt: DeliveryAttemptRecord;
      }>(`/api/events/${encodeURIComponent(eventId)}/replay`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ triggerSource: "heal" }),
      });

      const auditRes = await apiJson<{ audit: DriftAuditRecord }>(
        `/api/endpoints/${encodeURIComponent(endpointId)}/drift-audit`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({}),
        },
      );
      setLatestAudit(auditRes.audit);
      await loadEvents();
      if (selectedEventId === eventId) {
        await loadEventDetail(eventId);
      }

      const remainingDrift =
        auditRes.audit.churnRiskCount +
        auditRes.audit.revenueLeakCount +
        auditRes.audit.planMismatchCount;

      setBannerNotice({
        kind: replayRes.ok ? "info" : "error",
        text: replayRes.ok
          ? `Healed via event ${eventId} (HTTP ${replayRes.attempt.httpStatus}). Remaining drifted customers: ${remainingDrift}.`
          : `Heal replay failed (${replayRes.attempt.errorMessage ?? `HTTP ${replayRes.attempt.httpStatus}`}).`,
      });
    } catch (err) {
      setBannerNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleCreateEndpoint = async (e: FormEvent) => {
    e.preventDefault();
    setBusyKey("create-endpoint");
    setBannerNotice(null);
    try {
      const data = await apiJson<{
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
      }>("/api/endpoints", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: epName,
          provider: epProvider,
          targetUrl: epTargetUrl,
          snapshotUrl: epSnapshotUrl || undefined,
          snapshotAuthToken: epSnapshotToken || undefined,
          signingSecret: epSecret || undefined,
        }),
      });
      setEpName("");
      setEpTargetUrl("");
      setEpSnapshotUrl("");
      setEpSnapshotToken("");
      setEpSecret("");
      setOneTimeSecretBanner({
        endpointId: data.endpoint.id,
        endpointName: data.endpoint.name,
        action: "created",
        plaintextSigningSecret: data.plaintextSigningSecret,
      });
      await loadEndpoints();
      setSelectedDriftEndpointId(data.endpoint.id);
      setBannerNotice({
        kind: "info",
        text: `Endpoint "${data.endpoint.name}" created with ingest key ${data.endpoint.ingestKey}.`,
      });
    } catch (err) {
      setBannerNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleRevealSecret = async (endpointId: string) => {
    if (revealedSecrets[endpointId]) {
      setRevealedSecrets((prev) => {
        const next = { ...prev };
        delete next[endpointId];
        return next;
      });
      return;
    }

    setBusyKey(`reveal:${endpointId}`);
    setBannerNotice(null);
    try {
      const data = await apiJson<{ id: string; signingSecret: string }>(
        `/api/endpoints/${encodeURIComponent(endpointId)}/reveal-secret`,
        { method: "POST" },
      );
      setRevealedSecrets((prev) => ({
        ...prev,
        [endpointId]: data.signingSecret,
      }));
    } catch (err) {
      setBannerNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleRotateSecret = async (endpointId: string) => {
    setBusyKey(`rotate:${endpointId}`);
    setBannerNotice(null);
    try {
      const data = await apiJson<{
        endpoint: EndpointPublicView;
        plaintextSigningSecret: string;
        secondaryExpiresAt: string;
      }>(`/api/endpoints/${encodeURIComponent(endpointId)}/rotate-secret`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ overlapHours: 24 }),
      });

      setRevealedSecrets((prev) => {
        const next = { ...prev };
        delete next[endpointId];
        return next;
      });
      setOneTimeSecretBanner({
        endpointId: data.endpoint.id,
        endpointName: data.endpoint.name,
        action: "rotated",
        plaintextSigningSecret: data.plaintextSigningSecret,
        secondaryExpiresAt: data.secondaryExpiresAt,
      });
      await loadEndpoints();
      setBannerNotice({
        kind: "info",
        text: `Rotated signing secret for "${data.endpoint.name}" with a 24h dual-secret overlap window.`,
      });
    } catch (err) {
      setBannerNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleSendTestEvent = async (endpointId: string) => {
    setBusyKey(`test:${endpointId}`);
    setBannerNotice(null);
    try {
      const res = await apiJson<{
        event: WebhookEventRecord;
        job?: DeliveryJobRecord | null;
      }>(`/api/endpoints/${encodeURIComponent(endpointId)}/test-event`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario: "paid" }),
      });
      await loadEvents();
      setSelectedEventId(res.event.id);
      await loadEventDetail(res.event.id);
      setBannerNotice({
        kind:
          res.event.deliveryStatus === "delivered" || res.event.deliveryStatus === "queued"
            ? "info"
            : "error",
        text: `Sent signed test event (${res.event.eventType}) → ${DELIVERY_STATUS_LABELS[res.event.deliveryStatus]}.`,
      });
    } catch (err) {
      setBannerNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteEndpoint = async (endpointId: string, name: string) => {
    setBusyKey(`delete:${endpointId}`);
    setBannerNotice(null);
    try {
      await apiJson(`/api/endpoints/${encodeURIComponent(endpointId)}`, {
        method: "DELETE",
      });
      setRevealedSecrets((prev) => {
        const next = { ...prev };
        delete next[endpointId];
        return next;
      });
      if (oneTimeSecretBanner?.endpointId === endpointId) {
        setOneTimeSecretBanner(null);
      }
      await Promise.all([loadEndpoints(), loadEvents()]);
      setBannerNotice({ kind: "info", text: `Deleted endpoint "${name}".` });
    } catch (err) {
      setBannerNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const failedEventCount = useMemo(
    () =>
      events.filter(
        (ev) => ev.deliveryStatus === "failed" || ev.deliveryStatus === "dead_letter",
      ).length,
    [events],
  );

  const openDriftCount = useMemo(() => {
    if (!latestAudit) {
      return 0;
    }
    return (
      latestAudit.churnRiskCount +
      latestAudit.revenueLeakCount +
      latestAudit.planMismatchCount
    );
  }, [latestAudit]);

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">HL</div>
          <div>
            <h1 className="brand-title">HookLedger</h1>
            <p className="brand-subtitle">
              Billing Webhook Ledger, Replay Proxy &amp; Entitlement Drift Auditor
            </p>
          </div>
        </div>
        <div className="topbar-meta">
          <span className="metric-chip">
            Endpoints <strong>{endpoints.length}</strong>
          </span>
          <span className="metric-chip">
            Events <strong>{events.length}</strong>
          </span>
          <span className="metric-chip">
            Failed / DLQ <strong>{failedEventCount}</strong>
          </span>
        </div>
      </header>

      <section className="demo-banner">
        <div className="demo-copy">
          <h2>Interactive Billing Incident Sandbox</h2>
          <p>
            Seed a Stripe billing endpoint with 5 real HMAC-signed events, 1 bad-signature probe,
            1 duplicate delivery, and 2 live entitlement drifts ready to replay &amp; heal.
          </p>
        </div>
        <div className="demo-actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={busyKey === "demo"}
            onClick={handleSeedDemo}
          >
            {busyKey === "demo" ? "Seeding Incident…" : "Load Realistic Billing Incident"}
          </button>
        </div>
      </section>

      {bannerNotice && (
        <div className={`alert-banner ${bannerNotice.kind}`} role="status">
          <span>{bannerNotice.text}</span>
          <button
            type="button"
            className="alert-close"
            aria-label="Dismiss message"
            onClick={() => setBannerNotice(null)}
          >
            ×
          </button>
        </div>
      )}

      <nav className="tabs-nav" aria-label="Primary sections">
        <button
          type="button"
          className={`tab-btn ${activeTab === "inbox" ? "active" : ""}`}
          onClick={() => setActiveTab("inbox")}
        >
          Webhook Inbox
          <span className="tab-count">{events.length}</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "drift" ? "active" : ""}`}
          onClick={() => setActiveTab("drift")}
        >
          Entitlement Drift
          <span className="tab-count">{openDriftCount}</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "endpoints" ? "active" : ""}`}
          onClick={() => setActiveTab("endpoints")}
        >
          Endpoints
          <span className="tab-count">{endpoints.length}</span>
        </button>
      </nav>

      {activeTab === "inbox" && (
        <section>
          <div className="toolbar">
            <div className="toolbar-left">
              <div className="search-input-wrap">
                <input
                  type="search"
                  className="input"
                  placeholder="Search email, event type, customer ID…"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
              </div>
              <div className="endpoint-filter-wrap">
                <select
                  className="select"
                  aria-label="Filter by endpoint"
                  value={endpointFilter}
                  onChange={(e) => setEndpointFilter(e.target.value)}
                >
                  <option value="all">All Endpoints</option>
                  {endpoints.map((ep) => (
                    <option key={ep.id} value={ep.id}>
                      {ep.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div className="filter-pills">
              {STATUS_FILTERS.map((item) => (
                <button
                  key={item.value}
                  type="button"
                  className={`filter-pill ${statusFilter === item.value ? "active" : ""}`}
                  onClick={() => setStatusFilter(item.value)}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>

          <div className="inbox-layout">
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Ingested Webhook Events</h2>
                <span className="cell-sub mono">{events.length} shown</span>
              </div>

              {events.length === 0 ? (
                <div className="empty-state">
                  <strong>No webhook events match your current filters</strong>
                  Load the realistic billing incident above or create an endpoint and send a signed
                  test event.
                </div>
              ) : (
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Event</th>
                        <th>Customer</th>
                        <th>Plan &amp; Amount</th>
                        <th>Status</th>
                        <th>Time</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.map((ev) => (
                        <tr
                          key={ev.id}
                          className={`event-row ${selectedEventId === ev.id ? "selected" : ""}`}
                          onClick={() => setSelectedEventId(ev.id)}
                        >
                          <td>
                            <div className="cell-primary mono">{ev.eventType}</div>
                            <div className="cell-sub mono">
                              <span className="pill pill-provider">{ev.provider}</span>{" "}
                              {ev.providerEventId ?? ev.id}
                            </div>
                          </td>
                          <td>
                            <div className="cell-primary">
                              {ev.customerEmail ?? ev.customerId ?? "—"}
                            </div>
                            <div className="cell-sub mono">{ev.customerId ?? "no customer_id"}</div>
                          </td>
                          <td>
                            <div className="cell-primary mono">{ev.planId ?? "—"}</div>
                            <div className="cell-sub mono">
                              {formatCurrency(ev.amountCents, ev.currency)}
                            </div>
                          </td>
                          <td>
                            <span className={`pill pill-${ev.deliveryStatus}`}>
                              {DELIVERY_STATUS_LABELS[ev.deliveryStatus]}
                            </span>
                          </td>
                          <td className="mono">{formatTime(ev.createdAt)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Event Inspector</h2>
                {selectedEventDetail && (
                  <span className="cell-sub mono">{selectedEventDetail.event.id}</span>
                )}
              </div>

              {!selectedEventDetail ? (
                <div className="empty-state">
                  <strong>Select an event to inspect</strong>
                  View parsed billing attributes, delivery queue status, delivery timeline, raw
                  headers, and replay controls.
                </div>
              ) : (
                <div className="inspector-body">
                  <div className="kv-grid">
                    <div className="kv-card">
                      <div className="kv-label">Customer Email</div>
                      <div className="kv-value">
                        {selectedEventDetail.event.customerEmail ?? "—"}
                      </div>
                    </div>
                    <div className="kv-card">
                      <div className="kv-label">Customer ID</div>
                      <div className="kv-value mono">
                        {selectedEventDetail.event.customerId ?? "—"}
                      </div>
                    </div>
                    <div className="kv-card">
                      <div className="kv-label">Subscription ID</div>
                      <div className="kv-value mono">
                        {selectedEventDetail.event.subscriptionId ?? "—"}
                      </div>
                    </div>
                    <div className="kv-card">
                      <div className="kv-label">Plan &amp; Status</div>
                      <div className="kv-value mono">
                        {selectedEventDetail.event.planId ?? "—"} /{" "}
                        {selectedEventDetail.event.billingStatus ?? "—"}
                      </div>
                    </div>
                    <div className="kv-card">
                      <div className="kv-label">Amount</div>
                      <div className="kv-value mono">
                        {formatCurrency(
                          selectedEventDetail.event.amountCents,
                          selectedEventDetail.event.currency,
                        )}
                      </div>
                    </div>
                    <div className="kv-card">
                      <div className="kv-label">HMAC Signature</div>
                      <div className="kv-value">
                        {selectedEventDetail.event.signatureValid ? (
                          <span className="pill pill-delivered">Verified</span>
                        ) : (
                          <span className="pill pill-rejected_signature">Invalid</span>
                        )}
                      </div>
                    </div>
                  </div>

                  {selectedEventDetail.deliveryJob && (
                    <div className="job-status-box">
                      <div className="attempt-top">
                        <span className="section-heading" style={{ margin: 0 }}>
                          Delivery Queue &amp; Retry Job
                        </span>
                        <span
                          className={`pill pill-${
                            selectedEventDetail.deliveryJob.status === "succeeded"
                              ? "delivered"
                              : selectedEventDetail.deliveryJob.status === "failed_retrying"
                                ? "failed"
                                : selectedEventDetail.deliveryJob.status
                          }`}
                        >
                          {DELIVERY_JOB_LABELS[selectedEventDetail.deliveryJob.status]}
                        </span>
                      </div>
                      <div className="job-meta mono">
                        <span>
                          Job: <strong>{selectedEventDetail.deliveryJob.id}</strong>
                        </span>
                        <span>
                          Attempts:{" "}
                          <strong>
                            {selectedEventDetail.deliveryJob.attemptCount} /{" "}
                            {selectedEventDetail.deliveryJob.maxAttempts}
                          </strong>
                        </span>
                        {(selectedEventDetail.deliveryJob.status === "queued" ||
                          selectedEventDetail.deliveryJob.status === "failed_retrying") && (
                          <span>
                            Next Run:{" "}
                            <strong>
                              {formatDateTime(selectedEventDetail.deliveryJob.nextRunAt)}
                            </strong>
                          </span>
                        )}
                      </div>
                      {selectedEventDetail.deliveryJob.lastError && (
                        <div className="attempt-error">
                          Last Error: {selectedEventDetail.deliveryJob.lastError}
                        </div>
                      )}
                    </div>
                  )}

                  <div className="replay-box">
                    <div className="replay-row">
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={busyKey === `replay:${selectedEventDetail.event.id}`}
                        onClick={() =>
                          handleReplay(selectedEventDetail.event.id, {
                            triggerSource: "manual",
                          })
                        }
                      >
                        {busyKey === `replay:${selectedEventDetail.event.id}`
                          ? "Replaying…"
                          : "Replay to Target"}
                      </button>
                    </div>
                    <div className="replay-row">
                      <input
                        type="url"
                        className="input mono"
                        aria-label="Localhost replay URL"
                        placeholder="http://localhost:3000/webhooks/stripe"
                        value={localhostUrl}
                        onChange={(e) => setLocalhostUrl(e.target.value)}
                      />
                      <button
                        type="button"
                        className="btn"
                        disabled={
                          !localhostUrl.trim() ||
                          busyKey === `replay:${selectedEventDetail.event.id}`
                        }
                        onClick={() =>
                          handleReplay(selectedEventDetail.event.id, {
                            targetUrl: localhostUrl.trim(),
                            triggerSource: "localhost_replay",
                          })
                        }
                      >
                        Replay to Localhost
                      </button>
                    </div>
                  </div>

                  <div>
                    <h3 className="section-heading">
                      Delivery Attempt Timeline ({selectedEventDetail.attempts.length})
                    </h3>
                    {selectedEventDetail.attempts.length === 0 ? (
                      <div className="attempt-card">
                        No outbound delivery attempts recorded (event is{" "}
                        <span className="mono">{selectedEventDetail.event.deliveryStatus}</span>).
                      </div>
                    ) : (
                      <div className="attempt-list">
                        {selectedEventDetail.attempts.map((attempt, idx) => (
                          <div key={attempt.id} className="attempt-card">
                            <div className="attempt-top">
                              <span className="mono">
                                <strong>#{idx + 1}</strong> · {attempt.triggerSource} ·{" "}
                                {attempt.httpStatus !== null
                                  ? `HTTP ${attempt.httpStatus}`
                                  : "Network Error"}{" "}
                                · {attempt.latencyMs}ms
                              </span>
                              <span
                                className={`pill ${attempt.ok ? "pill-delivered" : "pill-failed"}`}
                              >
                                {attempt.ok ? "OK" : "Failed"}
                              </span>
                            </div>
                            <div className="attempt-meta mono">
                              {attempt.targetUrl} · {formatTime(attempt.createdAt)}
                            </div>
                            {attempt.errorMessage && (
                              <div className="attempt-error">{attempt.errorMessage}</div>
                            )}
                            {attempt.responseBody && (
                              <div className="attempt-meta mono">{attempt.responseBody}</div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div>
                    <h3 className="section-heading">Raw Headers</h3>
                    <pre className="code-block">
                      {JSON.stringify(selectedEventDetail.event.headers, null, 2)}
                    </pre>
                  </div>

                  <div>
                    <div className="panel-header" style={{ padding: "0 0 8px", border: "none" }}>
                      <h3 className="section-heading" style={{ margin: 0 }}>
                        Raw Payload
                      </h3>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          handleCopy("payload", prettyJson(selectedEventDetail.event.rawBody))
                        }
                      >
                        {copiedId === "payload" ? "Copied" : "Copy JSON"}
                      </button>
                    </div>
                    <pre className="code-block">
                      {prettyJson(selectedEventDetail.event.rawBody)}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {activeTab === "drift" && (
        <section>
          <div className="drift-header-bar">
            <div className="drift-controls">
              <select
                className="select"
                aria-label="Select endpoint for drift audit"
                value={selectedDriftEndpointId}
                onChange={(e) => setSelectedDriftEndpointId(e.target.value)}
              >
                {endpoints.length === 0 && <option value="">No endpoints configured</option>}
                {endpoints.map((ep) => (
                  <option key={ep.id} value={ep.id}>
                    {ep.name} ({ep.provider})
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn btn-primary"
                disabled={!selectedDriftEndpointId || busyKey === "audit"}
                onClick={() => handleRunDriftAudit(selectedDriftEndpointId)}
              >
                {busyKey === "audit" ? "Auditing…" : "Re-run Drift Audit"}
              </button>
            </div>
            {latestAudit && (
              <span className="cell-sub mono">
                Last audit: {formatTime(latestAudit.createdAt)} · {latestAudit.totalChecked}{" "}
                customers checked
              </span>
            )}
          </div>

          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Synced</div>
              <div className="kpi-value emerald">{latestAudit?.syncedCount ?? 0}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Churn Risks</div>
              <div className="kpi-value rose">{latestAudit?.churnRiskCount ?? 0}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Revenue Leaks</div>
              <div className="kpi-value amber">{latestAudit?.revenueLeakCount ?? 0}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Plan Mismatches</div>
              <div className="kpi-value accent">{latestAudit?.planMismatchCount ?? 0}</div>
            </div>
          </div>

          <div className="panel drift-table-panel">
            <div className="panel-header">
              <h2 className="panel-title">Provider vs. Application Entitlement Diff</h2>
              {latestAudit && <span className="cell-sub mono">{latestAudit.id}</span>}
            </div>

            {!latestAudit || latestAudit.items.length === 0 ? (
              <div className="empty-state">
                <strong>No drift audit results yet</strong>
                Load the realistic billing incident or select an endpoint with a snapshot URL and
                click Re-run Drift Audit.
              </div>
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Customer</th>
                      <th>Provider State</th>
                      <th>App State</th>
                      <th>Drift Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {latestAudit.items.map((item) => {
                      const isDrifted = item.driftKind !== "synced";
                      const healBusy = busyKey === `heal:${item.latestEventId ?? ""}`;
                      return (
                        <tr key={item.id}>
                          <td>
                            <div className="cell-primary">
                              {item.customerEmail ?? item.customerId}
                            </div>
                            <div className="cell-sub mono">{item.customerId}</div>
                          </td>
                          <td className="mono">
                            <div>{item.providerPlan ?? "—"}</div>
                            <div className="cell-sub">{item.providerStatus ?? "—"}</div>
                          </td>
                          <td className="mono">
                            <div>{item.appPlan ?? "missing"}</div>
                            <div className="cell-sub">{item.appStatus ?? "missing"}</div>
                          </td>
                          <td>
                            <span className={`pill pill-${item.driftKind}`}>
                              {DRIFT_LABELS[item.driftKind]}
                            </span>
                          </td>
                          <td>
                            {isDrifted && item.latestEventId ? (
                              <button
                                type="button"
                                className="btn btn-sm btn-heal"
                                disabled={healBusy}
                                onClick={() =>
                                  handleReplayAndHeal(
                                    selectedDriftEndpointId,
                                    item.latestEventId as string,
                                  )
                                }
                              >
                                {healBusy ? "Healing…" : "Replay & Heal"}
                              </button>
                            ) : (
                              <span className="cell-sub mono">
                                {item.healedAt ? "Healed" : "In sync"}
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      )}

      {activeTab === "endpoints" && (
        <section>
          {oneTimeSecretBanner && (
            <div className="secret-banner" role="status">
              <div className="secret-banner-copy">
                <strong>
                  {oneTimeSecretBanner.action === "created"
                    ? `One-Time Signing Secret for "${oneTimeSecretBanner.endpointName}"`
                    : `New Rotated Signing Secret for "${oneTimeSecretBanner.endpointName}"`}
                </strong>
                <p>
                  Copy this signing secret now. Server listings return only masked values (
                  {oneTimeSecretBanner.secondaryExpiresAt
                    ? `previous secret remains valid until ${formatDateTime(oneTimeSecretBanner.secondaryExpiresAt)}`
                    : "AES-256-GCM encrypted at rest"}
                  ).
                </p>
                <div className="secret-banner-value mono">
                  {oneTimeSecretBanner.plaintextSigningSecret}
                </div>
              </div>
              <div className="secret-banner-actions">
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() =>
                    handleCopy(
                      "one-time-secret",
                      oneTimeSecretBanner.plaintextSigningSecret,
                    )
                  }
                >
                  {copiedId === "one-time-secret" ? "Copied" : "Copy Secret"}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setOneTimeSecretBanner(null)}
                >
                  Dismiss
                </button>
              </div>
            </div>
          )}

          <div className="endpoints-grid">
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Create Webhook Endpoint</h2>
              </div>
              <form className="form-stack" onSubmit={handleCreateEndpoint}>
                <div className="field">
                  <label htmlFor="ep-name">Endpoint Name</label>
                  <input
                    id="ep-name"
                    className="input"
                    required
                    placeholder="Production Stripe Billing"
                    value={epName}
                    onChange={(e) => setEpName(e.target.value)}
                  />
                </div>

                <div className="field">
                  <label htmlFor="ep-provider">Billing Provider</label>
                  <select
                    id="ep-provider"
                    className="select"
                    value={epProvider}
                    onChange={(e) => setEpProvider(e.target.value as Provider)}
                  >
                    {PROVIDERS.map((provider) => (
                      <option key={provider} value={provider}>
                        {provider}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="field">
                  <label htmlFor="ep-target">Target Webhook URL</label>
                  <input
                    id="ep-target"
                    type="url"
                    className="input mono"
                    required
                    placeholder="https://api.myapp.com/webhooks/stripe"
                    value={epTargetUrl}
                    onChange={(e) => setEpTargetUrl(e.target.value)}
                  />
                </div>

                <div className="field">
                  <label htmlFor="ep-snapshot">Entitlement Snapshot URL (optional)</label>
                  <input
                    id="ep-snapshot"
                    type="url"
                    className="input mono"
                    placeholder="https://api.myapp.com/internal/entitlements"
                    value={epSnapshotUrl}
                    onChange={(e) => setEpSnapshotUrl(e.target.value)}
                  />
                </div>

                <div className="field">
                  <label htmlFor="ep-snapshot-token">
                    Snapshot Bearer Token (optional, encrypted at rest)
                  </label>
                  <input
                    id="ep-snapshot-token"
                    className="input mono"
                    placeholder="tok_snapshot_..."
                    value={epSnapshotToken}
                    onChange={(e) => setEpSnapshotToken(e.target.value)}
                  />
                </div>

                <div className="field">
                  <label htmlFor="ep-secret">Signing Secret (auto-generated if blank)</label>
                  <input
                    id="ep-secret"
                    className="input mono"
                    placeholder="whsec_..."
                    value={epSecret}
                    onChange={(e) => setEpSecret(e.target.value)}
                  />
                </div>

                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={busyKey === "create-endpoint"}
                >
                  {busyKey === "create-endpoint" ? "Creating…" : "Create Endpoint"}
                </button>
              </form>
            </div>

            <div className="endpoint-cards">
              {endpoints.length === 0 ? (
                <div className="panel">
                  <div className="empty-state">
                    <strong>No endpoints configured</strong>
                    Create an endpoint on the left or click Load Realistic Billing Incident to
                    explore a live billing scenario.
                  </div>
                </div>
              ) : (
                endpoints.map((ep) => {
                  const ingestUrl = `${window.location.origin}/ingest/${ep.ingestKey}`;
                  const revealedValue = revealedSecrets[ep.id];
                  const secretVisible = Boolean(revealedValue);

                  return (
                    <article key={ep.id} className="endpoint-card">
                      <div className="endpoint-card-top">
                        <div>
                          <div className="endpoint-name-row">
                            <span className="pill pill-provider">{ep.provider}</span>
                            <h3 className="endpoint-name">{ep.name}</h3>
                            <span className={`pill pill-circuit-${ep.circuitState}`}>
                              {CIRCUIT_LABELS[ep.circuitState]}
                              {ep.consecutiveFailures > 0
                                ? ` (${ep.consecutiveFailures} failures)`
                                : ""}
                            </span>
                            {ep.hasSecondarySecret && (
                              <span className="pill pill-queued">Dual-Secret Overlap</span>
                            )}
                            {ep.hasSnapshotAuthToken && (
                              <span className="pill pill-provider">Snapshot Auth Set</span>
                            )}
                          </div>
                          <div className="cell-sub mono">{ep.id}</div>
                        </div>
                        <div className="endpoint-card-actions">
                          <button
                            type="button"
                            className="btn btn-sm btn-primary"
                            disabled={busyKey === `test:${ep.id}`}
                            onClick={() => handleSendTestEvent(ep.id)}
                          >
                            {busyKey === `test:${ep.id}` ? "Sending…" : "Send Signed Test Event"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busyKey === `rotate:${ep.id}`}
                            onClick={() => handleRotateSecret(ep.id)}
                          >
                            {busyKey === `rotate:${ep.id}`
                              ? "Rotating…"
                              : "Rotate Secret (24h Overlap)"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            disabled={busyKey === `delete:${ep.id}`}
                            onClick={() => handleDeleteEndpoint(ep.id, ep.name)}
                          >
                            Delete
                          </button>
                        </div>
                      </div>

                      <div className="endpoint-detail-rows">
                        <div className="endpoint-detail-row">
                          <span className="endpoint-detail-key">Ingest URL</span>
                          <span className="endpoint-detail-val">{ingestUrl}</span>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => handleCopy(`ingest:${ep.id}`, ingestUrl)}
                          >
                            {copiedId === `ingest:${ep.id}` ? "Copied" : "Copy"}
                          </button>
                        </div>

                        <div className="endpoint-detail-row">
                          <span className="endpoint-detail-key">Target URL</span>
                          <span className="endpoint-detail-val">{ep.targetUrl}</span>
                        </div>

                        {ep.snapshotUrl && (
                          <div className="endpoint-detail-row">
                            <span className="endpoint-detail-key">Snapshot URL</span>
                            <span className="endpoint-detail-val">{ep.snapshotUrl}</span>
                          </div>
                        )}

                        <div className="endpoint-detail-row">
                          <span className="endpoint-detail-key">Signing Secret</span>
                          <span className="endpoint-detail-val">
                            {secretVisible ? revealedValue : ep.signingSecretMasked}
                          </span>
                          <div style={{ display: "flex", gap: "6px" }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={busyKey === `reveal:${ep.id}`}
                              onClick={() => handleRevealSecret(ep.id)}
                            >
                              {busyKey === `reveal:${ep.id}`
                                ? "Loading…"
                                : secretVisible
                                  ? "Hide Secret"
                                  : "Reveal Secret"}
                            </button>
                            {secretVisible && revealedValue && (
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => handleCopy(`secret:${ep.id}`, revealedValue)}
                              >
                                {copiedId === `secret:${ep.id}` ? "Copied" : "Copy"}
                              </button>
                            )}
                          </div>
                        </div>

                        {ep.hasSecondarySecret && ep.secretRotationExpiresAt && (
                          <div className="endpoint-detail-row">
                            <span className="endpoint-detail-key">Overlap Window</span>
                            <span className="endpoint-detail-val">
                              Previous signing secret remains accepted until{" "}
                              {formatDateTime(ep.secretRotationExpiresAt)}
                            </span>
                          </div>
                        )}
                      </div>
                    </article>
                  );
                })
              )}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
