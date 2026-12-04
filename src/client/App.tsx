import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import {
  ALERT_CHANNEL_KINDS,
  DRIFT_SOURCE_MODES,
  PROVIDERS,
  WORKSPACE_ROLES,
  type AlertChannelKind,
  type AlertChannelPublicView,
  type AlertDeliveryRecord,
  type ApiKeyPublicView,
  type AuthMeResponse,
  type BulkReplayResult,
  type CircuitState,
  type DeliveryAttemptRecord,
  type DeliveryChannel,
  type DeliveryJobRecord,
  type DeliveryJobStatus,
  type DeliveryStatus,
  type DriftAuditRecord,
  type DriftKind,
  type DriftScheduleRecord,
  type DriftSourceMode,
  type EndpointPublicView,
  type Provider,
  type RetentionPurgeResult,
  type TunnelSessionRecord,
  type WebhookEventRecord,
  type WorkspaceRole,
} from "../shared/types.ts";

type ActiveTab = "inbox" | "drift" | "endpoints" | "ops";

interface OneTimeSecretBanner {
  endpointId: string;
  endpointName: string;
  action: "created" | "rotated";
  plaintextSigningSecret: string;
  secondaryExpiresAt?: string | null;
}

interface EditEndpointDraft {
  name: string;
  targetUrl: string;
  snapshotUrl: string;
  snapshotAuthToken: string;
  clearSnapshotAuthToken: boolean;
  providerApiKey: string;
  clearProviderApiKey: boolean;
}

class ApiHttpError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiHttpError";
    this.status = status;
  }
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

const SOURCE_MODE_LABELS: Record<DriftSourceMode, string> = {
  webhook_ledger: "webhook_ledger",
  provider_api: "provider_api",
  hybrid: "hybrid",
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
    throw new ApiHttpError(errMsg, response.status);
  }
  return parsed as T;
}

export function App() {
  const [authLoading, setAuthLoading] = useState(true);
  const [auth, setAuth] = useState<AuthMeResponse | null>(null);
  const [loginEmail, setLoginEmail] = useState("founder@acme.io");
  const [magicLinkInfo, setMagicLinkInfo] = useState<{
    email: string;
    expiresAt: string;
    devToken?: string;
  } | null>(null);
  const [manualToken, setManualToken] = useState("");
  const [authNotice, setAuthNotice] = useState<{ kind: "info" | "error"; text: string } | null>(
    null,
  );

  const [showApiKeysModal, setShowApiKeysModal] = useState(false);
  const [apiKeys, setApiKeys] = useState<ApiKeyPublicView[]>([]);
  const [newKeyName, setNewKeyName] = useState("");
  const [newKeyRole, setNewKeyRole] = useState<WorkspaceRole>("member");
  const [createdPlaintextKey, setCreatedPlaintextKey] = useState<string | null>(null);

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
  const [epProviderKey, setEpProviderKey] = useState("");
  const [epSecret, setEpSecret] = useState("");
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, string>>({});
  const [oneTimeSecretBanner, setOneTimeSecretBanner] =
    useState<OneTimeSecretBanner | null>(null);
  const [editingEndpointId, setEditingEndpointId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState<EditEndpointDraft | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [tunnels, setTunnels] = useState<TunnelSessionRecord[]>([]);
  const [alertChannels, setAlertChannels] = useState<AlertChannelPublicView[]>([]);
  const [alertDeliveries, setAlertDeliveries] = useState<AlertDeliveryRecord[]>([]);
  const [driftSchedules, setDriftSchedules] = useState<DriftScheduleRecord[]>([]);

  const [alertKind, setAlertKind] = useState<AlertChannelKind>("slack");
  const [alertLabel, setAlertLabel] = useState("");
  const [alertTarget, setAlertTarget] = useState("");
  const [alertSecret, setAlertSecret] = useState("");
  const [alertNotifyDrift, setAlertNotifyDrift] = useState(true);
  const [alertNotifyDlq, setAlertNotifyDlq] = useState(true);

  const [schedEndpointId, setSchedEndpointId] = useState("");
  const [schedInterval, setSchedInterval] = useState("1440");
  const [schedSourceMode, setSchedSourceMode] = useState<DriftSourceMode>("webhook_ledger");
  const [retentionDaysInput, setRetentionDaysInput] = useState("30");

  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [bannerNotice, setBannerNotice] = useState<{
    kind: "info" | "error";
    text: string;
  } | null>(null);

  const handleAuthError = useCallback((err: unknown): boolean => {
    if (err instanceof ApiHttpError && err.status === 401) {
      setAuth({
        authenticated: false,
        authMode: "required",
        authMethod: null,
        user: null,
        workspace: null,
      });
      return true;
    }
    return false;
  }, []);

  const loadAuth = useCallback(async () => {
    setAuthLoading(true);
    try {
      const me = await apiJson<AuthMeResponse>("/api/auth/me");
      setAuth(me);
    } catch (err) {
      if (err instanceof ApiHttpError && err.status === 401) {
        setAuth({
          authenticated: false,
          authMode: "required",
          authMethod: null,
          user: null,
          workspace: null,
        });
      } else {
        setAuthNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setAuthLoading(false);
    }
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const urlMagicToken = params.get("magicToken")?.trim() ?? "";
    if (urlMagicToken) {
      params.delete("magicToken");
      const cleanQuery = params.toString();
      const cleanUrl = `${window.location.pathname}${cleanQuery ? `?${cleanQuery}` : ""}${window.location.hash}`;
      window.history.replaceState({}, "", cleanUrl);
      void (async () => {
        setAuthLoading(true);
        try {
          await apiJson<{ ok: boolean }>("/api/auth/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token: urlMagicToken }),
          });
          setAuthNotice(null);
        } catch (err) {
          setAuthNotice({
            kind: "error",
            text: err instanceof Error ? err.message : String(err),
          });
        } finally {
          await loadAuth();
        }
      })();
      return;
    }
    void loadAuth();
  }, [loadAuth]);

  const isAuthenticated = Boolean(auth?.authenticated && auth.workspace);

  const loadEndpoints = useCallback(async () => {
    const data = await apiJson<{ endpoints: EndpointPublicView[] }>("/api/endpoints");
    setEndpoints(data.endpoints);
    setSelectedDriftEndpointId((prev) => {
      if (prev && data.endpoints.some((ep) => ep.id === prev)) {
        return prev;
      }
      return data.endpoints[0]?.id ?? "";
    });
    setSchedEndpointId((prev) => {
      if (prev && data.endpoints.some((ep) => ep.id === prev)) {
        return prev;
      }
      return data.endpoints[0]?.id ?? "";
    });
    return data.endpoints;
  }, []);

  const loadTunnels = useCallback(async () => {
    try {
      const data = await apiJson<{ tunnels: TunnelSessionRecord[] }>("/api/tunnels");
      setTunnels(data.tunnels);
    } catch {
      setTunnels([]);
    }
  }, []);

  useEffect(() => {
    if (!isAuthenticated) {
      return;
    }
    const intervalId = setInterval(() => {
      if (document.visibilityState === "hidden") {
        return;
      }
      void loadTunnels();
    }, 5000);
    return () => clearInterval(intervalId);
  }, [isAuthenticated, loadTunnels]);

  const loadOpsData = useCallback(async () => {
    try {
      const [channelsRes, deliveriesRes, schedulesRes, tunnelsRes] = await Promise.all([
        apiJson<{ channels: AlertChannelPublicView[] }>("/api/alert-channels"),
        apiJson<{ deliveries: AlertDeliveryRecord[] }>("/api/alert-deliveries?limit=30"),
        apiJson<{ schedules: DriftScheduleRecord[] }>("/api/drift-schedules"),
        apiJson<{ tunnels: TunnelSessionRecord[] }>("/api/tunnels"),
      ]);
      setAlertChannels(channelsRes.channels);
      setAlertDeliveries(deliveriesRes.deliveries);
      setDriftSchedules(schedulesRes.schedules);
      setTunnels(tunnelsRes.tunnels);
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }, [handleAuthError]);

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

  const loadApiKeys = useCallback(async () => {
    try {
      const data = await apiJson<{ apiKeys: ApiKeyPublicView[] }>("/api/api-keys");
      setApiKeys(data.apiKeys);
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }, [handleAuthError]);

  useEffect(() => {
    if (!isAuthenticated) {
      return;
    }
    loadEndpoints().catch((err) => {
      if (!handleAuthError(err)) {
        setBannerNotice({ kind: "error", text: err.message });
      }
    });
    void loadOpsData();
  }, [handleAuthError, isAuthenticated, loadEndpoints, loadOpsData]);

  useEffect(() => {
    if (isAuthenticated && activeTab === "ops") {
      void loadOpsData();
    }
  }, [activeTab, isAuthenticated, loadOpsData]);

  useEffect(() => {
    if (!isAuthenticated) {
      return;
    }
    loadEvents().catch((err) => {
      if (!handleAuthError(err)) {
        setBannerNotice({ kind: "error", text: err.message });
      }
    });
  }, [handleAuthError, isAuthenticated, loadEvents]);

  useEffect(() => {
    if (!isAuthenticated) {
      return;
    }
    void loadEventDetail(selectedEventId);
  }, [isAuthenticated, loadEventDetail, selectedEventId]);

  useEffect(() => {
    if (!isAuthenticated) {
      return;
    }
    if (selectedDriftEndpointId) {
      void loadDriftAudits(selectedDriftEndpointId);
    } else {
      setLatestAudit(null);
    }
  }, [isAuthenticated, loadDriftAudits, selectedDriftEndpointId]);

  useEffect(() => {
    if (isAuthenticated && showApiKeysModal) {
      void loadApiKeys();
    }
  }, [isAuthenticated, loadApiKeys, showApiKeysModal]);

  // Poll briefly while any event is actively queued or processing in the background worker.
  useEffect(() => {
    if (!isAuthenticated) {
      return;
    }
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
  }, [
    events,
    isAuthenticated,
    loadEndpoints,
    loadEventDetail,
    loadEvents,
    selectedEventDetail,
    selectedEventId,
  ]);

  const handleRequestMagicLink = async (e: FormEvent) => {
    e.preventDefault();
    setBusyKey("auth-request");
    setAuthNotice(null);
    try {
      const res = await apiJson<{
        ok: boolean;
        email: string;
        expiresAt: string;
        emailDelivered?: boolean;
        devToken?: string;
      }>("/api/auth/request-link", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: loginEmail }),
      });
      setMagicLinkInfo({
        email: res.email,
        expiresAt: res.expiresAt,
        devToken: res.devToken,
      });
      if (res.devToken) {
        setManualToken(res.devToken);
      }
      setAuthNotice({
        kind: "info",
        text: res.devToken
          ? `Local magic link generated for ${res.email}. Click Complete Local Sign-In below.`
          : res.emailDelivered
            ? `Sign-in link emailed to ${res.email}. Click the link in your inbox or paste the verification token below.`
            : `Magic link issued for ${res.email}. Configure RESEND_API_KEY to email links automatically, or paste the verification token below.`,
      });
    } catch (err) {
      setAuthNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleVerifyMagicLink = async (tokenToVerify: string) => {
    setBusyKey("auth-verify");
    setAuthNotice(null);
    try {
      await apiJson<{ ok: boolean }>("/api/auth/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: tokenToVerify.trim() }),
      });
      setMagicLinkInfo(null);
      setManualToken("");
      setAuthNotice(null);
      await loadAuth();
    } catch (err) {
      setAuthNotice({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleSignOut = async () => {
    setBusyKey("auth-logout");
    try {
      await apiJson<{ ok: boolean }>("/api/auth/logout", { method: "POST" });
    } catch {
      // Clear local state regardless.
    } finally {
      setBusyKey(null);
      setShowApiKeysModal(false);
      setApiKeys([]);
      setCreatedPlaintextKey(null);
      setEndpoints([]);
      setEvents([]);
      setSelectedEventId(null);
      setSelectedEventDetail(null);
      setLatestAudit(null);
      setRevealedSecrets({});
      setOneTimeSecretBanner(null);
      setBannerNotice(null);
      await loadAuth();
    }
  };

  const handleCreateApiKey = async (e: FormEvent) => {
    e.preventDefault();
    setBusyKey("create-api-key");
    setBannerNotice(null);
    try {
      const res = await apiJson<{ apiKey: ApiKeyPublicView; plaintextKey: string }>(
        "/api/api-keys",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: newKeyName, role: newKeyRole }),
        },
      );
      setCreatedPlaintextKey(res.plaintextKey);
      setNewKeyName("");
      await loadApiKeys();
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleRevokeApiKey = async (keyId: string) => {
    setBusyKey(`revoke-key:${keyId}`);
    setBannerNotice(null);
    try {
      await apiJson<{ revoked: boolean }>(`/api/api-keys/${encodeURIComponent(keyId)}`, {
        method: "DELETE",
      });
      await loadApiKeys();
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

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
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleReplay = async (
    eventId: string,
    opts: { targetUrl?: string; triggerSource: string; channel?: DeliveryChannel },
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

      await Promise.all([
        loadEvents(),
        loadEndpoints(),
        loadTunnels(),
        loadEventDetail(eventId),
      ]);
      setBannerNotice({
        kind: res.ok ? "info" : "error",
        text: res.ok
          ? `Replayed ${eventId} via ${res.attempt.deliveryChannel} to ${res.attempt.targetUrl} (HTTP ${res.attempt.httpStatus}, ${res.attempt.latencyMs}ms).`
          : `Replay to ${res.attempt.targetUrl} failed (${res.attempt.errorMessage ?? `HTTP ${res.attempt.httpStatus}`}).`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleBulkReplayFailed = async () => {
    setBusyKey("bulk-replay");
    setBannerNotice(null);
    try {
      const res = await apiJson<BulkReplayResult>("/api/events/bulk-replay", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...(endpointFilter !== "all" ? { endpointId: endpointFilter } : {}),
          statuses: ["failed", "dead_letter"],
          limit: 100,
          staggerMs: 250,
        }),
      });
      await Promise.all([loadEvents(), loadEndpoints()]);
      setBannerNotice({
        kind: "info",
        text: `Bulk replay matched ${res.matchedCount} events: queued ${res.enqueuedCount}, skipped ${res.skippedCount} already active.`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleCreateAlertChannel = async (e: FormEvent) => {
    e.preventDefault();
    setBusyKey("alert-create");
    setBannerNotice(null);
    try {
      const res = await apiJson<{ channel: AlertChannelPublicView }>("/api/alert-channels", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: alertKind,
          label: alertLabel,
          target: alertTarget,
          signingSecret: alertSecret.trim() || undefined,
          notifyOnDrift: alertNotifyDrift,
          notifyOnDlq: alertNotifyDlq,
        }),
      });
      setAlertLabel("");
      setAlertTarget("");
      setAlertSecret("");
      await loadOpsData();
      setBannerNotice({
        kind: "info",
        text: `Created ${res.channel.kind} alert channel "${res.channel.label}".`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleAlertChannel = async (channel: AlertChannelPublicView) => {
    setBusyKey(`alert-toggle:${channel.id}`);
    setBannerNotice(null);
    try {
      await apiJson(`/api/alert-channels/${encodeURIComponent(channel.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: !channel.enabled }),
      });
      await loadOpsData();
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleTestAlertChannel = async (channel: AlertChannelPublicView) => {
    setBusyKey(`alert-test:${channel.id}`);
    setBannerNotice(null);
    try {
      const res = await apiJson<{ delivery: AlertDeliveryRecord }>(
        `/api/alert-channels/${encodeURIComponent(channel.id)}/test`,
        { method: "POST" },
      );
      await loadOpsData();
      setBannerNotice({
        kind: res.delivery.status === "sent" ? "info" : "error",
        text:
          res.delivery.status === "sent"
            ? `Test alert sent to "${channel.label}".`
            : `Test alert failed: ${res.delivery.errorMessage ?? "unknown error"}`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteAlertChannel = async (channel: AlertChannelPublicView) => {
    setBusyKey(`alert-del:${channel.id}`);
    setBannerNotice(null);
    try {
      await apiJson(`/api/alert-channels/${encodeURIComponent(channel.id)}`, {
        method: "DELETE",
      });
      await loadOpsData();
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleSaveDriftSchedule = async (e: FormEvent) => {
    e.preventDefault();
    if (!schedEndpointId) return;
    setBusyKey("sched-save");
    setBannerNotice(null);
    try {
      const intervalMinutes = Number.parseInt(schedInterval, 10);
      await apiJson(
        `/api/endpoints/${encodeURIComponent(schedEndpointId)}/drift-schedule`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            enabled: true,
            intervalMinutes,
            sourceMode: schedSourceMode,
          }),
        },
      );
      await loadOpsData();
      setBannerNotice({
        kind: "info",
        text: `Saved drift audit schedule (${intervalMinutes}m · ${schedSourceMode}).`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleRunDriftSchedule = async (endpointId: string) => {
    setBusyKey(`sched-run:${endpointId}`);
    setBannerNotice(null);
    try {
      const res = await apiJson<{
        result: { audit: DriftAuditRecord | null; alertsSent: number; error: string | null } | null;
      }>(`/api/endpoints/${encodeURIComponent(endpointId)}/drift-schedule/run`, {
        method: "POST",
      });
      await Promise.all([loadOpsData(), loadDriftAudits(endpointId)]);
      const errMsg = res.result?.error;
      setBannerNotice({
        kind: errMsg ? "error" : "info",
        text: errMsg
          ? `Scheduled audit error: ${errMsg}`
          : `Scheduled audit finished (${res.result?.audit?.totalChecked ?? 0} checked, ${res.result?.alertsSent ?? 0} alert(s) dispatched).`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteDriftSchedule = async (endpointId: string) => {
    setBusyKey(`sched-del:${endpointId}`);
    setBannerNotice(null);
    try {
      await apiJson(`/api/endpoints/${encodeURIComponent(endpointId)}/drift-schedule`, {
        method: "DELETE",
      });
      await loadOpsData();
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handlePurgeRetention = async (e: FormEvent) => {
    e.preventDefault();
    setBusyKey("purge-retention");
    setBannerNotice(null);
    try {
      const retentionDays = Number.parseInt(retentionDaysInput, 10);
      const res = await apiJson<{ result: RetentionPurgeResult }>("/api/maintenance/purge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ retentionDays }),
      });
      await Promise.all([loadEvents(), loadOpsData()]);
      setBannerNotice({
        kind: "info",
        text: `Purged ${res.result.deletedEvents} events, ${res.result.deletedAlertDeliveries} alert deliveries, and ${res.result.deletedTunnelSessions} closed tunnels older than ${res.result.retentionDays}d.`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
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
        text: `Drift audit complete (${data.audit.sourceMode}): ${data.audit.syncedCount}/${data.audit.totalChecked} synced, ${totalDrift} drifted.`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleProviderSync = async (endpointId: string) => {
    if (!endpointId) {
      return;
    }
    setBusyKey("sync");
    setBannerNotice(null);
    try {
      const data = await apiJson<{
        audit: DriftAuditRecord;
        syncedProviderCount: number;
        sourceMode: DriftSourceMode;
      }>(`/api/endpoints/${encodeURIComponent(endpointId)}/provider-sync`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      setLatestAudit(data.audit);
      const totalDrift =
        data.audit.churnRiskCount +
        data.audit.revenueLeakCount +
        data.audit.planMismatchCount;
      setBannerNotice({
        kind: "info",
        text: `Synced ${data.syncedProviderCount} provider subscriptions (${data.sourceMode}): ${data.audit.syncedCount}/${data.audit.totalChecked} synced, ${totalDrift} drifted.`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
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
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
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
          providerApiKey: epProviderKey || undefined,
          signingSecret: epSecret || undefined,
        }),
      });
      setEpName("");
      setEpTargetUrl("");
      setEpSnapshotUrl("");
      setEpSnapshotToken("");
      setEpProviderKey("");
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
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setBusyKey(null);
    }
  };

  const startEditingEndpoint = (ep: EndpointPublicView) => {
    if (editingEndpointId === ep.id) {
      setEditingEndpointId(null);
      setEditDraft(null);
      return;
    }
    setEditingEndpointId(ep.id);
    setEditDraft({
      name: ep.name,
      targetUrl: ep.targetUrl,
      snapshotUrl: ep.snapshotUrl ?? "",
      snapshotAuthToken: "",
      clearSnapshotAuthToken: false,
      providerApiKey: "",
      clearProviderApiKey: false,
    });
  };

  const handleSaveEndpointEdit = async (e: FormEvent, endpointId: string) => {
    e.preventDefault();
    if (!editDraft) {
      return;
    }
    setBusyKey(`edit:${endpointId}`);
    setBannerNotice(null);
    try {
      const payload: Record<string, unknown> = {
        name: editDraft.name,
        targetUrl: editDraft.targetUrl,
        snapshotUrl: editDraft.snapshotUrl.trim() ? editDraft.snapshotUrl.trim() : null,
      };
      if (editDraft.clearSnapshotAuthToken) {
        payload.snapshotAuthToken = null;
      } else if (editDraft.snapshotAuthToken.trim()) {
        payload.snapshotAuthToken = editDraft.snapshotAuthToken.trim();
      }
      if (editDraft.clearProviderApiKey) {
        payload.providerApiKey = null;
      } else if (editDraft.providerApiKey.trim()) {
        payload.providerApiKey = editDraft.providerApiKey.trim();
      }

      const data = await apiJson<{ endpoint: EndpointPublicView }>(
        `/api/endpoints/${encodeURIComponent(endpointId)}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        },
      );
      setEditingEndpointId(null);
      setEditDraft(null);
      await loadEndpoints();
      setBannerNotice({
        kind: "info",
        text: `Updated "${data.endpoint.name}" configuration.`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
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
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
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
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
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
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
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
      if (editingEndpointId === endpointId) {
        setEditingEndpointId(null);
        setEditDraft(null);
      }
      await Promise.all([loadEndpoints(), loadEvents()]);
      setBannerNotice({ kind: "info", text: `Deleted endpoint "${name}".` });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          kind: "error",
          text: err instanceof Error ? err.message : String(err),
        });
      }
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

  if (authLoading) {
    return (
      <div className="app-shell">
        <div className="auth-shell">
          <div className="panel auth-card">
            <div className="empty-state">
              <strong>Loading HookLedger Workspace…</strong>
              Checking session credentials.
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return (
      <div className="app-shell">
        <div className="auth-shell">
          <div className="panel auth-card">
            <div className="auth-card-head">
              <div className="brand">
                <div className="brand-mark">HL</div>
                <div>
                  <h1 className="brand-title">Workspace Sign-In</h1>
                  <p className="brand-subtitle">
                    Billing Webhook Ledger, Replay Proxy &amp; Entitlement Drift Auditor
                  </p>
                </div>
              </div>
            </div>

            {authNotice && (
              <div className={`alert-banner ${authNotice.kind}`} role="status">
                <span>{authNotice.text}</span>
                <button
                  type="button"
                  className="alert-close"
                  aria-label="Dismiss message"
                  onClick={() => setAuthNotice(null)}
                >
                  ×
                </button>
              </div>
            )}

            <form className="form-stack" onSubmit={handleRequestMagicLink}>
              <div className="field">
                <label htmlFor="auth-email">Work Email</label>
                <input
                  id="auth-email"
                  type="email"
                  className="input"
                  required
                  placeholder="founder@acme.io"
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                />
              </div>

              <button
                type="submit"
                className="btn btn-primary"
                disabled={busyKey === "auth-request"}
              >
                {busyKey === "auth-request" ? "Sending Magic Link…" : "Request Magic Link"}
              </button>
            </form>

            {magicLinkInfo?.devToken && (
              <div className="dev-signin-box">
                <div className="dev-signin-copy">
                  <strong>Local Development Magic Token Ready</strong>
                  <p>
                    Signed magic-link token generated for{" "}
                    <span className="mono">{magicLinkInfo.email}</span> (non-production mode).
                  </p>
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busyKey === "auth-verify"}
                  onClick={() => handleVerifyMagicLink(magicLinkInfo.devToken as string)}
                >
                  {busyKey === "auth-verify" ? "Signing In…" : "Complete Local Sign-In"}
                </button>
              </div>
            )}

            <form
              className="form-stack auth-token-form"
              onSubmit={(e) => {
                e.preventDefault();
                void handleVerifyMagicLink(manualToken);
              }}
            >
              <div className="field">
                <label htmlFor="auth-token">Magic Link Token</label>
                <input
                  id="auth-token"
                  className="input mono"
                  placeholder="ml_..."
                  value={manualToken}
                  onChange={(e) => setManualToken(e.target.value)}
                />
              </div>
              <button
                type="submit"
                className="btn"
                disabled={!manualToken.trim() || busyKey === "auth-verify"}
              >
                {busyKey === "auth-verify" ? "Verifying…" : "Verify Token & Sign In"}
              </button>
            </form>
          </div>
        </div>
      </div>
    );
  }

  const workspace = auth?.workspace;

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
          {workspace && (
            <span className="metric-chip workspace-chip">
              Workspace <strong>{workspace.name}</strong>
              <span className="pill pill-provider">{workspace.role}</span>
            </span>
          )}
          <span className="metric-chip">
            Endpoints <strong>{endpoints.length}</strong>
          </span>
          <span className="metric-chip">
            Events <strong>{events.length}</strong>
          </span>
          <span className="metric-chip">
            Failed / DLQ <strong>{failedEventCount}</strong>
          </span>
          {workspace?.role === "owner" && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                setCreatedPlaintextKey(null);
                setShowApiKeysModal(true);
              }}
            >
              API Keys
            </button>
          )}
          {auth?.authMode !== "none" && (
            <button
              type="button"
              className="btn btn-sm"
              disabled={busyKey === "auth-logout"}
              onClick={handleSignOut}
            >
              Sign Out
            </button>
          )}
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

      {showApiKeysModal && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="api-keys-modal-title"
          onClick={() => setShowApiKeysModal(false)}
        >
          <div className="panel modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <h2 id="api-keys-modal-title" className="panel-title">
                Workspace API Keys
              </h2>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowApiKeysModal(false)}
              >
                Close
              </button>
            </div>

            <div className="modal-body">
              {createdPlaintextKey && (
                <div className="secret-banner" style={{ marginTop: 0 }}>
                  <div className="secret-banner-copy">
                    <strong>One-Time API Key Created</strong>
                    <p>Copy this key now. HookLedger stores only its SHA-256 hash.</p>
                    <div className="secret-banner-value mono">{createdPlaintextKey}</div>
                  </div>
                  <div className="secret-banner-actions">
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      onClick={() => handleCopy("new-api-key", createdPlaintextKey)}
                    >
                      {copiedId === "new-api-key" ? "Copied" : "Copy Key"}
                    </button>
                  </div>
                </div>
              )}

              <form className="api-key-form" onSubmit={handleCreateApiKey}>
                <input
                  className="input"
                  required
                  placeholder="Key name (e.g. CI Drift Check)"
                  value={newKeyName}
                  onChange={(e) => setNewKeyName(e.target.value)}
                />
                <select
                  className="select"
                  aria-label="API Key Role"
                  value={newKeyRole}
                  onChange={(e) => setNewKeyRole(e.target.value as WorkspaceRole)}
                >
                  {WORKSPACE_ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={busyKey === "create-api-key"}
                >
                  {busyKey === "create-api-key" ? "Creating…" : "Create API Key"}
                </button>
              </form>

              {apiKeys.length === 0 ? (
                <div className="empty-state">
                  <strong>No API keys yet</strong>
                  Create an <span className="mono">hl_key_...</span> token for CI or CLI use.
                </div>
              ) : (
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Prefix</th>
                        <th>Role</th>
                        <th>Created</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {apiKeys.map((k) => (
                        <tr key={k.id}>
                          <td className="cell-primary">{k.name}</td>
                          <td className="mono">{k.keyPrefix}••••</td>
                          <td>
                            <span className="pill pill-provider">{k.role}</span>
                          </td>
                          <td className="mono">{formatDateTime(k.createdAt)}</td>
                          <td>
                            {k.revokedAt ? (
                              <span className="cell-sub mono">Revoked</span>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-sm btn-danger"
                                disabled={busyKey === `revoke-key:${k.id}`}
                                onClick={() => handleRevokeApiKey(k.id)}
                              >
                                Revoke
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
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
        <button
          type="button"
          className={`tab-btn ${activeTab === "ops" ? "active" : ""}`}
          onClick={() => setActiveTab("ops")}
        >
          Alerts &amp; Ops
          <span className="tab-count">{alertChannels.length + tunnels.length}</span>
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
                <div className="ops-actions">
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busyKey === "bulk-replay"}
                    onClick={handleBulkReplayFailed}
                  >
                    {busyKey === "bulk-replay" ? "Queueing…" : "Bulk Replay Failed"}
                  </button>
                  <span className="cell-sub mono">{events.length} shown</span>
                </div>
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
                    <div className="kv-card">
                      <div className="kv-label">Provider Timestamp</div>
                      <div className="kv-value mono">
                        {selectedEventDetail.event.providerCreatedAt
                          ? formatDateTime(selectedEventDetail.event.providerCreatedAt)
                          : "— (ingest fallback)"}
                      </div>
                    </div>
                    <div className="kv-card">
                      <div className="kv-label">Ingested At</div>
                      <div className="kv-value mono">
                        {formatDateTime(selectedEventDetail.event.createdAt)}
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
                      {tunnels.some(
                        (tun) => tun.endpointId === selectedEventDetail.event.endpointId,
                      ) && (
                        <button
                          type="button"
                          className="btn btn-success"
                          disabled={busyKey === `replay:${selectedEventDetail.event.id}`}
                          onClick={() =>
                            handleReplay(selectedEventDetail.event.id, {
                              channel: "ws_tunnel",
                              triggerSource: "tunnel_replay",
                            })
                          }
                        >
                          Replay via Tunnel
                        </button>
                      )}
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
                                <strong>#{idx + 1}</strong> ·{" "}
                                <span
                                  className={`pill pill-channel-${attempt.deliveryChannel}`}
                                >
                                  {attempt.deliveryChannel}
                                </span>{" "}
                                · {attempt.triggerSource} ·{" "}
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
              <button
                type="button"
                className="btn"
                disabled={!selectedDriftEndpointId || busyKey === "sync"}
                onClick={() => handleProviderSync(selectedDriftEndpointId)}
              >
                {busyKey === "sync" ? "Syncing…" : "Sync Provider API"}
              </button>
            </div>
            {latestAudit && (
              <div className="drift-meta-row">
                <span className={`pill pill-source-${latestAudit.sourceMode} mono`}>
                  {SOURCE_MODE_LABELS[latestAudit.sourceMode]}
                </span>
                <span className="cell-sub mono">
                  Last audit: {formatTime(latestAudit.createdAt)} · {latestAudit.totalChecked}{" "}
                  customers checked
                </span>
              </div>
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
              {latestAudit && (
                <div className="drift-meta-row">
                  <span className={`pill pill-source-${latestAudit.sourceMode} mono`}>
                    {SOURCE_MODE_LABELS[latestAudit.sourceMode]}
                  </span>
                  <span className="cell-sub mono">{latestAudit.id}</span>
                </div>
              )}
            </div>

            {!latestAudit || latestAudit.items.length === 0 ? (
              <div className="empty-state">
                <strong>No drift audit results yet</strong>
                Load the realistic billing incident or select an endpoint with a snapshot URL and
                click Re-run Drift Audit or Sync Provider API.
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
                            ) : isDrifted ? (
                              <span className="cell-sub mono">API-discovered drift</span>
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
                  <label htmlFor="ep-provider-key">
                    Provider Read-Only API Key (optional, encrypted at rest)
                  </label>
                  <input
                    id="ep-provider-key"
                    className="input mono"
                    placeholder="rk_live_... or keyId:keySecret"
                    value={epProviderKey}
                    onChange={(e) => setEpProviderKey(e.target.value)}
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
                  const isEditing = editingEndpointId === ep.id && editDraft !== null;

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
                            {ep.hasProviderApiKey && (
                              <span className="pill pill-delivered">Provider Read Key Set</span>
                            )}
                            {tunnels.some((tun) => tun.endpointId === ep.id) && (
                              <span className="pill pill-channel-ws_tunnel">Tunnel Live</span>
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
                            onClick={() => startEditingEndpoint(ep)}
                          >
                            {isEditing ? "Cancel Edit" : "Edit / Attach Provider Key"}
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
                          <span className="endpoint-detail-key">Provider Key</span>
                          <span className="endpoint-detail-val">
                            {ep.providerApiKeyMasked ?? "Not configured"}
                          </span>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => startEditingEndpoint(ep)}
                          >
                            {ep.hasProviderApiKey ? "Update Key" : "Attach Key"}
                          </button>
                        </div>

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

                        <div className="endpoint-detail-row">
                          <span className="endpoint-detail-key">CLI Tunnel</span>
                          <span className="endpoint-detail-val mono">
                            node src/cli.ts listen {ep.id} --to http://localhost:3000/webhooks/
                            {ep.provider}
                          </span>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() =>
                              handleCopy(
                                `listen:${ep.id}`,
                                `node src/cli.ts listen ${ep.id} --to http://localhost:3000/webhooks/${ep.provider}`,
                              )
                            }
                          >
                            {copiedId === `listen:${ep.id}` ? "Copied" : "Copy"}
                          </button>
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

                      {isEditing && editDraft && (
                        <form
                          className="edit-endpoint-form"
                          onSubmit={(e) => handleSaveEndpointEdit(e, ep.id)}
                        >
                          <div className="edit-endpoint-grid">
                            <div className="field">
                              <label htmlFor={`edit-name-${ep.id}`}>Name</label>
                              <input
                                id={`edit-name-${ep.id}`}
                                className="input"
                                required
                                value={editDraft.name}
                                onChange={(e) =>
                                  setEditDraft({ ...editDraft, name: e.target.value })
                                }
                              />
                            </div>
                            <div className="field">
                              <label htmlFor={`edit-target-${ep.id}`}>Target URL</label>
                              <input
                                id={`edit-target-${ep.id}`}
                                type="url"
                                className="input mono"
                                required
                                value={editDraft.targetUrl}
                                onChange={(e) =>
                                  setEditDraft({ ...editDraft, targetUrl: e.target.value })
                                }
                              />
                            </div>
                            <div className="field">
                              <label htmlFor={`edit-snapshot-${ep.id}`}>Snapshot URL</label>
                              <input
                                id={`edit-snapshot-${ep.id}`}
                                type="url"
                                className="input mono"
                                placeholder="https://api.myapp.com/internal/entitlements"
                                value={editDraft.snapshotUrl}
                                onChange={(e) =>
                                  setEditDraft({ ...editDraft, snapshotUrl: e.target.value })
                                }
                              />
                            </div>
                            <div className="field">
                              <label htmlFor={`edit-snap-token-${ep.id}`}>
                                Snapshot Bearer Token
                              </label>
                              <input
                                id={`edit-snap-token-${ep.id}`}
                                className="input mono"
                                placeholder={
                                  ep.hasSnapshotAuthToken
                                    ? "Leave blank to keep existing"
                                    : "tok_snapshot_..."
                                }
                                disabled={editDraft.clearSnapshotAuthToken}
                                value={editDraft.snapshotAuthToken}
                                onChange={(e) =>
                                  setEditDraft({
                                    ...editDraft,
                                    snapshotAuthToken: e.target.value,
                                  })
                                }
                              />
                              {ep.hasSnapshotAuthToken && (
                                <label className="checkbox-inline">
                                  <input
                                    type="checkbox"
                                    checked={editDraft.clearSnapshotAuthToken}
                                    onChange={(e) =>
                                      setEditDraft({
                                        ...editDraft,
                                        clearSnapshotAuthToken: e.target.checked,
                                      })
                                    }
                                  />
                                  Clear existing snapshot token
                                </label>
                              )}
                            </div>
                            <div className="field" style={{ gridColumn: "1 / -1" }}>
                              <label htmlFor={`edit-provider-key-${ep.id}`}>
                                Provider Read-Only API Key (Stripe rk_live_ / Razorpay keyId:secret /
                                LemonSqueezy)
                              </label>
                              <input
                                id={`edit-provider-key-${ep.id}`}
                                className="input mono"
                                placeholder={
                                  ep.providerApiKeyMasked
                                    ? `Leave blank to keep ${ep.providerApiKeyMasked}`
                                    : "rk_live_..."
                                }
                                disabled={editDraft.clearProviderApiKey}
                                value={editDraft.providerApiKey}
                                onChange={(e) =>
                                  setEditDraft({
                                    ...editDraft,
                                    providerApiKey: e.target.value,
                                  })
                                }
                              />
                              {ep.hasProviderApiKey && (
                                <label className="checkbox-inline">
                                  <input
                                    type="checkbox"
                                    checked={editDraft.clearProviderApiKey}
                                    onChange={(e) =>
                                      setEditDraft({
                                        ...editDraft,
                                        clearProviderApiKey: e.target.checked,
                                      })
                                    }
                                  />
                                  Clear existing provider API key
                                </label>
                              )}
                            </div>
                          </div>
                          <div className="edit-endpoint-actions">
                            <button
                              type="submit"
                              className="btn btn-sm btn-primary"
                              disabled={busyKey === `edit:${ep.id}`}
                            >
                              {busyKey === `edit:${ep.id}` ? "Saving…" : "Save Changes"}
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => {
                                setEditingEndpointId(null);
                                setEditDraft(null);
                              }}
                            >
                              Cancel
                            </button>
                          </div>
                        </form>
                      )}
                    </article>
                  );
                })
              )}
            </div>
          </div>
        </section>
      )}

      {activeTab === "ops" && (
        <section className="ops-stack">
          <div className="ops-grid">
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Alert Channels (Drift &amp; DLQ)</h2>
                <span className="cell-sub mono">{alertChannels.length} configured</span>
              </div>

              <div className="inspector-body">
                <form className="ops-stack" onSubmit={handleCreateAlertChannel}>
                  <div className="edit-endpoint-grid">
                    <div className="field">
                      <label htmlFor="alert-kind">Channel Kind</label>
                      <select
                        id="alert-kind"
                        className="select"
                        value={alertKind}
                        onChange={(e) => setAlertKind(e.target.value as AlertChannelKind)}
                      >
                        {ALERT_CHANNEL_KINDS.map((kind) => (
                          <option key={kind} value={kind}>
                            {kind}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="field">
                      <label htmlFor="alert-label">Label</label>
                      <input
                        id="alert-label"
                        className="input"
                        required
                        placeholder="#billing-alerts"
                        value={alertLabel}
                        onChange={(e) => setAlertLabel(e.target.value)}
                      />
                    </div>
                    <div className="field" style={{ gridColumn: "1 / -1" }}>
                      <label htmlFor="alert-target">
                        {alertKind === "email" ? "Recipient Email" : "Webhook URL"}
                      </label>
                      <input
                        id="alert-target"
                        type={alertKind === "email" ? "email" : "url"}
                        className="input mono"
                        required
                        placeholder={
                          alertKind === "email"
                            ? "oncall@acme.dev"
                            : "https://hooks.slack.com/services/..."
                        }
                        value={alertTarget}
                        onChange={(e) => setAlertTarget(e.target.value)}
                      />
                    </div>
                    {alertKind === "webhook" && (
                      <div className="field" style={{ gridColumn: "1 / -1" }}>
                        <label htmlFor="alert-secret">HMAC Signing Secret (optional)</label>
                        <input
                          id="alert-secret"
                          className="input mono"
                          placeholder="whsec_alert_..."
                          value={alertSecret}
                          onChange={(e) => setAlertSecret(e.target.value)}
                        />
                      </div>
                    )}
                  </div>
                  <div className="ops-actions">
                    <label className="checkbox-inline">
                      <input
                        type="checkbox"
                        checked={alertNotifyDrift}
                        onChange={(e) => setAlertNotifyDrift(e.target.checked)}
                      />
                      Alert on Drift
                    </label>
                    <label className="checkbox-inline">
                      <input
                        type="checkbox"
                        checked={alertNotifyDlq}
                        onChange={(e) => setAlertNotifyDlq(e.target.checked)}
                      />
                      Alert on Dead Letter
                    </label>
                    <button
                      type="submit"
                      className="btn btn-primary btn-sm"
                      disabled={busyKey === "alert-create"}
                    >
                      {busyKey === "alert-create" ? "Adding…" : "Add Alert Channel"}
                    </button>
                  </div>
                </form>

                {alertChannels.length === 0 ? (
                  <div className="empty-state">
                    <strong>No alert channels configured</strong>
                    Add a Slack, Discord, Webhook, or Email channel above to receive automated
                    drift and DLQ notifications.
                  </div>
                ) : (
                  <div className="ops-stack">
                    {alertChannels.map((ch) => (
                      <div key={ch.id} className="ops-item-card">
                        <div className="ops-item-top">
                          <span className="mono">
                            <span className="pill pill-provider">{ch.kind}</span>{" "}
                            <strong>{ch.label}</strong>
                          </span>
                          <span
                            className={`pill ${ch.enabled ? "pill-delivered" : "pill-failed"}`}
                          >
                            {ch.enabled ? "Enabled" : "Paused"}
                          </span>
                        </div>
                        <div className="cell-sub mono">{ch.targetMasked}</div>
                        <div className="ops-actions">
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busyKey === `alert-test:${ch.id}`}
                            onClick={() => handleTestAlertChannel(ch)}
                          >
                            {busyKey === `alert-test:${ch.id}` ? "Sending…" : "Send Test"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => handleToggleAlertChannel(ch)}
                          >
                            {ch.enabled ? "Pause" : "Enable"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            onClick={() => handleDeleteAlertChannel(ch)}
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Scheduled Drift Audits &amp; CLI Tunnels</h2>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void loadOpsData()}
                >
                  Refresh
                </button>
              </div>

              <div className="inspector-body">
                <form className="ops-stack" onSubmit={handleSaveDriftSchedule}>
                  <div className="edit-endpoint-grid">
                    <div className="field">
                      <label htmlFor="sched-endpoint">Endpoint</label>
                      <select
                        id="sched-endpoint"
                        className="select"
                        value={schedEndpointId}
                        onChange={(e) => setSchedEndpointId(e.target.value)}
                      >
                        {endpoints.length === 0 && <option value="">No endpoints</option>}
                        {endpoints.map((ep) => (
                          <option key={ep.id} value={ep.id}>
                            {ep.name}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="field">
                      <label htmlFor="sched-interval">Interval (minutes)</label>
                      <input
                        id="sched-interval"
                        type="number"
                        min={5}
                        max={43200}
                        className="input mono"
                        value={schedInterval}
                        onChange={(e) => setSchedInterval(e.target.value)}
                      />
                    </div>
                    <div className="field" style={{ gridColumn: "1 / -1" }}>
                      <label htmlFor="sched-mode">Reconciliation Mode</label>
                      <select
                        id="sched-mode"
                        className="select"
                        value={schedSourceMode}
                        onChange={(e) => setSchedSourceMode(e.target.value as DriftSourceMode)}
                      >
                        {DRIFT_SOURCE_MODES.map((m) => (
                          <option key={m} value={m}>
                            {m}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                  <button
                    type="submit"
                    className="btn btn-primary btn-sm"
                    disabled={!schedEndpointId || busyKey === "sched-save"}
                  >
                    Save Drift Schedule
                  </button>
                </form>

                {driftSchedules.map((sch) => {
                  const endpointName =
                    endpoints.find((ep) => ep.id === sch.endpointId)?.name ?? sch.endpointId;
                  return (
                    <div key={sch.id} className="ops-item-card">
                      <div className="ops-item-top">
                        <span>
                          <strong>{endpointName}</strong>{" "}
                          <span className="mono cell-sub">· {sch.intervalMinutes}m</span>
                        </span>
                        <span className={`pill pill-source-${sch.sourceMode} mono`}>
                          {sch.sourceMode}
                        </span>
                      </div>
                      <div className="cell-sub mono">
                        {sch.endpointId} · Next: {formatDateTime(sch.nextRunAt)}
                        {sch.lastRunAt ? ` · Last: ${formatDateTime(sch.lastRunAt)}` : ""}
                      </div>
                      {sch.lastError && <div className="attempt-error">{sch.lastError}</div>}
                      <div className="ops-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busyKey === `sched-run:${sch.endpointId}`}
                          onClick={() => handleRunDriftSchedule(sch.endpointId)}
                        >
                          {busyKey === `sched-run:${sch.endpointId}` ? "Running…" : "Run Now"}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={() => handleDeleteDriftSchedule(sch.endpointId)}
                        >
                          Remove
                        </button>
                      </div>
                    </div>
                  );
                })}

                <div className="ops-item-card">
                  <div className="ops-item-top">
                    <strong>Active WebSocket CLI Tunnels ({tunnels.length})</strong>
                  </div>
                  {tunnels.length === 0 ? (
                    <div className="cell-sub">
                      No active tunnels. Run{" "}
                      <span className="mono">
                        node src/cli.ts listen {endpoints[0]?.id ?? "<endpointId>"} --to
                        http://localhost:3000/webhooks
                      </span>
                    </div>
                  ) : (
                    tunnels.map((tun) => {
                      const epName =
                        endpoints.find((ep) => ep.id === tun.endpointId)?.name ?? tun.endpointId;
                      return (
                        <div key={tun.id} className="cell-sub mono">
                          <span className="pill pill-channel-ws_tunnel">connected</span>{" "}
                          <strong>{epName}</strong> ({tun.endpointId}) → {tun.localTargetUrl} (hb{" "}
                          {formatTime(tun.lastHeartbeatAt)})
                        </div>
                      );
                    })
                  )}
                </div>

                <form className="ops-item-card" onSubmit={handlePurgeRetention}>
                  <div className="ops-item-top">
                    <strong>Retention Purge (Owner Only)</strong>
                  </div>
                  <div className="ops-actions">
                    <input
                      type="number"
                      min={1}
                      max={3650}
                      className="input mono"
                      aria-label="Retention days"
                      style={{ maxWidth: "110px" }}
                      value={retentionDaysInput}
                      onChange={(e) => setRetentionDaysInput(e.target.value)}
                    />
                    <span className="cell-sub">days</span>
                    <button
                      type="submit"
                      className="btn btn-sm btn-danger"
                      disabled={busyKey === "purge-retention"}
                    >
                      {busyKey === "purge-retention" ? "Purging…" : "Purge Expired Events"}
                    </button>
                  </div>
                </form>
              </div>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Recent Alert Deliveries</h2>
              <span className="cell-sub mono">{alertDeliveries.length} logged</span>
            </div>
            {alertDeliveries.length === 0 ? (
              <div className="empty-state">No alert deliveries recorded yet.</div>
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Event Kind</th>
                      <th>Channel</th>
                      <th>Status</th>
                      <th>HTTP</th>
                      <th>Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alertDeliveries.map((d) => {
                      const channelLabel =
                        alertChannels.find((ch) => ch.id === d.channelId)?.label ?? d.channelId;
                      return (
                        <tr key={d.id}>
                          <td className="mono">{d.eventKind}</td>
                          <td>{channelLabel}</td>
                          <td>
                            <span
                              className={`pill ${d.status === "sent" ? "pill-delivered" : "pill-failed"}`}
                            >
                              {d.status}
                            </span>
                          </td>
                          <td className="mono">{d.httpStatus ?? (d.errorMessage || "ok")}</td>
                          <td className="mono">{formatTime(d.createdAt)}</td>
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
    </div>
  );
}
