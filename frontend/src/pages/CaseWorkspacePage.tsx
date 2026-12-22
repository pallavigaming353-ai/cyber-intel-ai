import { useMemo, useState, type FormEvent } from "react";
import {
  cancelRun,
  evidenceDownloadUrl,
  getCaseGraph,
  getCaseTimeline,
  listCaseRuns,
  listEvidence,
  listObservations,
  listProviders,
  previewPlan,
  reportDownloadUrl,
  retryRun,
  startRun,
  uploadEvidence,
  verifyEvidence,
  verifyObservation,
} from "../api/osint";
import { AlertBanner } from "../components/AlertBanner";
import { Badge, type BadgeTone } from "../components/Badge";
import { Modal } from "../components/Modal";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { useAsync } from "../hooks/useAsync";
import type {
  GraphEdge,
  GraphNode,
  IdentifierType,
  InvestigationRecord,
  OSINTObservationRecord,
  OSINTRunDetail,
  ProviderHealthItem,
} from "../types/api";

type WorkspaceTab = "runs" | "observations" | "evidence" | "graph" | "timeline" | "reports";

const IDENTIFIER_OPTIONS: Array<{ value: IdentifierType; label: string }> = [
  { value: "domain", label: "Website / Domain" },
  { value: "ip_address", label: "Public IP Address" },
  { value: "email", label: "Email Address" },
  { value: "username", label: "Username" },
  { value: "phone", label: "Phone Number (E.164)" },
  { value: "social_url", label: "Social / Web URL" },
];

const ENTITY_COLORS: Record<string, string> = {
  domain: "#38bdf8",
  subdomain: "#7dd3fc",
  ip_address: "#f59e0b",
  email: "#a78bfa",
  username: "#34d399",
  phone: "#fb7185",
  url: "#60a5fa",
  organization: "#f97316",
  asn: "#eab308",
  nameserver: "#2dd4bf",
  mx_host: "#c084fc",
};

function runStatusTone(status: string): BadgeTone {
  if (status === "completed" || status === "ok" || status === "success") return "ok";
  if (status === "partial" || status === "running" || status === "queued" || status === "pending") {
    return "warn";
  }
  if (status === "failed" || status === "error" || status === "ssrf_blocked" || status === "timeout") {
    return "danger";
  }
  return "neutral";
}

function confidenceTone(confidence: string): BadgeTone {
  if (confidence === "high") return "ok";
  if (confidence === "medium") return "info";
  if (confidence === "low") return "warn";
  return "neutral";
}

function verifyTone(status: string): BadgeTone {
  if (status === "verified") return "ok";
  if (status === "rejected") return "danger";
  return "warn";
}

export function CaseWorkspacePage({
  record,
  onBack,
}: {
  record: InvestigationRecord;
  onBack: () => void;
}) {
  const caseId = record.case_id;
  const [tab, setTab] = useState<WorkspaceTab>("runs");
  const [notice, setNotice] = useState<{ variant: "ok" | "danger" | "warn" | "info"; text: string } | null>(null);

  const providersState = useAsync(() => listProviders(), []);
  const runsState = useAsync(() => listCaseRuns(caseId), [caseId]);
  const obsState = useAsync(() => listObservations(caseId), [caseId]);
  const evidenceState = useAsync(() => listEvidence(caseId), [caseId]);
  const graphState = useAsync(() => getCaseGraph(caseId), [caseId]);
  const timelineState = useAsync(() => getCaseTimeline(caseId), [caseId]);

  // Run wizard state
  const defaultType: IdentifierType =
    record.identifier_type === "other" ? "domain" : record.identifier_type;
  const [targetType, setTargetType] = useState<IdentifierType>(defaultType);
  const [targetValue, setTargetValue] = useState(record.identifier_value);
  const [purposeOverride, setPurposeOverride] = useState(record.lawful_purpose);
  const [selectedProviders, setSelectedProviders] = useState<string[]>([]);
  const [useMock, setUseMock] = useState(false);
  const [planResult, setPlanResult] = useState<{
    identifier_type: string;
    normalized_target: string;
    use_mock: boolean;
    providers: ProviderHealthItem[];
  } | null>(null);
  const [runBusy, setRunBusy] = useState(false);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);

  // Observation inspector state
  const [obsFilter, setObsFilter] = useState("");
  const [obsVerifyFilter, setObsVerifyFilter] = useState<string>("all");
  const [activeObs, setActiveObs] = useState<OSINTObservationRecord | null>(null);
  const [verifyStatus, setVerifyStatus] = useState<"verified" | "rejected" | "unverified">("verified");
  const [verifyNote, setVerifyNote] = useState("");
  const [verifyBusy, setVerifyBusy] = useState(false);

  // Evidence Vault state
  const [verifyResults, setVerifyResults] = useState<
    Record<string, { intact: boolean; sha256_hash: string; byte_size: number } | { error: string }>
  >({});
  const [evName, setEvName] = useState("");
  const [evType, setEvType] = useState("public_note");
  const [evSourceName, setEvSourceName] = useState("Manual Analyst Entry");
  const [evSourceUrl, setEvSourceUrl] = useState("");
  const [evText, setEvText] = useState("");
  const [evUploading, setEvUploading] = useState(false);

  // Graph selection state
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);

  const reloadAll = async () => {
    await Promise.all([
      runsState.reload(),
      obsState.reload(),
      evidenceState.reload(),
      graphState.reload(),
      timelineState.reload(),
    ]);
  };

  const compatibleProviders = useMemo(() => {
    const all = providersState.data?.providers ?? [];
    return all.filter((p) => {
      if (useMock) return p.source_type === "mock" || p.supported_types.includes(targetType);
      return p.source_type !== "mock" && p.supported_types.includes(targetType);
    });
  }, [providersState.data, targetType, useMock]);

  const activeRun: OSINTRunDetail | null = useMemo(() => {
    const list = runsState.data ?? [];
    if (list.length === 0) return null;
    if (selectedRunId) {
      return list.find((r) => r.run_id === selectedRunId) ?? list[0];
    }
    return list[0];
  }, [runsState.data, selectedRunId]);

  const filteredObservations = useMemo(() => {
    const q = obsFilter.trim().toLowerCase();
    return (obsState.data ?? []).filter((o) => {
      if (obsVerifyFilter !== "all" && o.verification_status !== obsVerifyFilter) return false;
      if (!q) return true;
      return (
        o.provider_name.toLowerCase().includes(q) ||
        o.entity_value.toLowerCase().includes(q) ||
        o.summary.toLowerCase().includes(q) ||
        o.observation_type.toLowerCase().includes(q)
      );
    });
  }, [obsState.data, obsFilter, obsVerifyFilter]);

  const toggleProvider = (name: string) => {
    setSelectedProviders((prev) =>
      prev.includes(name) ? prev.filter((item) => item !== name) : [...prev, name],
    );
  };

  const handlePreviewPlan = async () => {
    setNotice(null);
    setRunBusy(true);
    try {
      const plan = await previewPlan({
        identifier_type: targetType,
        identifier_value: targetValue.trim(),
        providers: selectedProviders.length > 0 ? selectedProviders : undefined,
        use_mock: useMock,
      });
      setPlanResult(plan);
      setNotice({
        variant: plan.use_mock ? "warn" : "info",
        text: `Plan validated for ${plan.identifier_type}: ${plan.normalized_target} (${plan.providers.length} provider(s)).`,
      });
    } catch (err) {
      setNotice({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to preview investigation plan.",
      });
    } finally {
      setRunBusy(false);
    }
  };

  const handleStartRun = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    setRunBusy(true);
    try {
      const created = await startRun(caseId, {
        identifier_type: targetType,
        identifier_value: targetValue.trim(),
        lawful_purpose: purposeOverride.trim() || undefined,
        providers: selectedProviders.length > 0 ? selectedProviders : undefined,
        use_mock: useMock,
      });
      setSelectedRunId(created.run_id);
      setPlanResult(null);
      setNotice({
        variant: created.use_mock ? "warn" : "ok",
        text: `Run ${created.run_id} finished with status "${created.status}" (${created.observations.length} observation(s)).`,
      });
      await reloadAll();
    } catch (err) {
      setNotice({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to execute OSINT run.",
      });
    } finally {
      setRunBusy(false);
    }
  };

  const handleCancelRun = async (runId: string) => {
    setNotice(null);
    try {
      await cancelRun(caseId, runId);
      setNotice({ variant: "info", text: `Cancellation requested for ${runId}.` });
      await runsState.reload();
    } catch (err) {
      setNotice({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to cancel run.",
      });
    }
  };

  const handleRetryRun = async (runId: string) => {
    setNotice(null);
    setRunBusy(true);
    try {
      const retried = await retryRun(caseId, runId);
      setSelectedRunId(retried.run_id);
      setNotice({
        variant: "ok",
        text: `Retry run ${retried.run_id} finished with status "${retried.status}".`,
      });
      await reloadAll();
    } catch (err) {
      setNotice({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to retry run.",
      });
    } finally {
      setRunBusy(false);
    }
  };

  const openInspector = (obs: OSINTObservationRecord) => {
    setActiveObs(obs);
    setVerifyStatus(
      obs.verification_status === "verified" || obs.verification_status === "rejected"
        ? obs.verification_status
        : "verified",
    );
    setVerifyNote("");
  };

  const handleVerifyObservation = async (e: FormEvent) => {
    e.preventDefault();
    if (!activeObs) return;
    setVerifyBusy(true);
    try {
      const updated = await verifyObservation(
        caseId,
        activeObs.id,
        verifyStatus,
        verifyNote.trim(),
      );
      setActiveObs(updated);
      setNotice({
        variant: "ok",
        text: `Observation ${updated.id} marked as ${updated.verification_status}.`,
      });
      await obsState.reload();
    } catch (err) {
      setNotice({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to update verification status.",
      });
    } finally {
      setVerifyBusy(false);
    }
  };

  const handleVerifyEvidence = async (evidenceId: string) => {
    try {
      const result = await verifyEvidence(caseId, evidenceId);
      setVerifyResults((prev) => ({ ...prev, [evidenceId]: result }));
      setNotice({
        variant: result.intact ? "ok" : "danger",
        text: result.intact
          ? `Evidence ${evidenceId} SHA-256 verified intact.`
          : `Integrity mismatch detected for evidence ${evidenceId}!`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Verification failed.";
      setVerifyResults((prev) => ({ ...prev, [evidenceId]: { error: msg } }));
      setNotice({ variant: "danger", text: msg });
    }
  };

  const handleUploadEvidence = async (e: FormEvent) => {
    e.preventDefault();
    setEvUploading(true);
    setNotice(null);
    try {
      const created = await uploadEvidence(caseId, {
        artifact_name: evName.trim(),
        artifact_type: evType,
        content_type: "text/plain",
        content_text: evText,
        source_name: evSourceName.trim(),
        source_url: evSourceUrl.trim() || undefined,
      });
      setEvName("");
      setEvSourceUrl("");
      setEvText("");
      setNotice({
        variant: created.is_duplicate ? "warn" : "ok",
        text: created.is_duplicate
          ? `Artifact stored as ${created.evidence_id} (duplicate of ${created.duplicate_of_evidence_id}).`
          : `Artifact stored in Evidence Vault as ${created.evidence_id}.`,
      });
      await evidenceState.reload();
    } catch (err) {
      setNotice({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to store evidence artifact.",
      });
    } finally {
      setEvUploading(false);
    }
  };

  // Compute radial SVG layout for entity graph
  const graphLayout = useMemo(() => {
    const nodes = graphState.data?.nodes ?? [];
    const edges = graphState.data?.edges ?? [];
    const cx = 380;
    const cy = 220;
    const radius = Math.max(95, Math.min(165, nodes.length * 14));
    const positions = new Map<string, { x: number; y: number }>();

    if (nodes.length === 1) {
      positions.set(nodes[0].id, { x: cx, y: cy });
    } else if (nodes.length > 1) {
      const sorted = [...nodes].sort((a, b) => b.observation_count - a.observation_count);
      positions.set(sorted[0].id, { x: cx, y: cy });
      const ring = sorted.slice(1);
      ring.forEach((n, idx) => {
        const angle = (2 * Math.PI * idx) / ring.length - Math.PI / 2;
        positions.set(n.id, {
          x: cx + Math.cos(angle) * radius,
          y: cy + Math.sin(angle) * radius,
        });
      });
    }

    return { nodes, edges, positions };
  }, [graphState.data]);

  const TABS: Array<{ key: WorkspaceTab; label: string; count?: number }> = [
    { key: "runs", label: "Run Wizard & Status", count: runsState.data?.length },
    { key: "observations", label: "Observations", count: obsState.data?.length },
    { key: "evidence", label: "Evidence Vault", count: evidenceState.data?.length },
    { key: "graph", label: "Entity Graph", count: graphState.data?.nodes.length },
    { key: "timeline", label: "Timeline", count: timelineState.data?.events.length },
    { key: "reports", label: "Reports" },
  ];

  return (
    <div className="space-y-5">
      {/* Workspace Header */}
      <section className="intel-card flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className="intel-btn-ghost" onClick={onBack}>
              Back to Cases
            </button>
            <span className="font-mono text-xs text-sky-300">{record.case_id}</span>
            <Badge tone="info">{record.status}</Badge>
          </div>
          <h2 className="text-lg font-bold text-white">{record.title}</h2>
          <p className="text-xs text-slate-400">
            Ref: {record.case_reference} • Target:{" "}
            <span className="font-mono text-slate-200">
              {record.identifier_type}: {record.identifier_value}
            </span>
          </p>
        </div>
        <button type="button" className="intel-btn-ghost" onClick={() => void reloadAll()}>
          Refresh Workspace
        </button>
      </section>

      {notice && <AlertBanner variant={notice.variant}>{notice.text}</AlertBanner>}

      {/* Tab Navigation */}
      <div className="flex flex-wrap gap-2 border-b border-intel-border pb-2" role="tablist">
        {TABS.map((t) => (
          <button
            key={t.key}
            type="button"
            role="tab"
            aria-selected={tab === t.key}
            onClick={() => setTab(t.key)}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              tab === t.key
                ? "bg-intel-glow/20 text-intel-glow ring-1 ring-intel-glow/40"
                : "text-slate-300 hover:bg-intel-panel hover:text-white"
            }`}
          >
            {t.label}
            {typeof t.count === "number" ? ` (${t.count})` : ""}
          </button>
        ))}
      </div>

      {/* TAB 1: RUN WIZARD & PROVIDER STATUS */}
      {tab === "runs" && (
        <div className="space-y-6">
          <section className="intel-card" aria-label="Start OSINT investigation run">
            <h3 className="mb-3 text-base font-semibold text-white">New Investigation Run</h3>
            <form onSubmit={(e) => void handleStartRun(e)} className="space-y-4">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <div>
                  <label htmlFor="osint-id-type" className="intel-label">
                    Identifier Type
                  </label>
                  <select
                    id="osint-id-type"
                    className="intel-input"
                    value={targetType}
                    onChange={(e) => {
                      setTargetType(e.target.value as IdentifierType);
                      setSelectedProviders([]);
                      setPlanResult(null);
                    }}
                  >
                    {IDENTIFIER_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label htmlFor="osint-id-value" className="intel-label">
                    Target Identifier
                  </label>
                  <input
                    id="osint-id-value"
                    required
                    className="intel-input font-mono"
                    value={targetValue}
                    onChange={(e) => {
                      setTargetValue(e.target.value);
                      setPlanResult(null);
                    }}
                    placeholder="example.com"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="osint-purpose" className="intel-label">
                  Lawful Purpose
                </label>
                <input
                  id="osint-purpose"
                  className="intel-input"
                  value={purposeOverride}
                  onChange={(e) => setPurposeOverride(e.target.value)}
                />
              </div>

              <div className="rounded-lg border border-intel-border bg-intel-bg/60 p-3">
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold uppercase text-slate-300">
                    Providers for {targetType} (leave unchecked for automatic selection)
                  </span>
                  <label className="flex cursor-pointer items-center gap-2 text-xs text-amber-300">
                    <input
                      type="checkbox"
                      checked={useMock}
                      onChange={(e) => {
                        setUseMock(e.target.checked);
                        setSelectedProviders([]);
                        setPlanResult(null);
                      }}
                    />
                    [MOCK TEST] Use controlled mock provider
                  </label>
                </div>

                {useMock && (
                  <div className="mb-3">
                    <AlertBanner variant="warn">
                      Mock mode enabled: returned observations are tagged{" "}
                      <code>source_type=&quot;mock&quot;</code> and{" "}
                      <code>data_status=&quot;mock&quot;</code>. They are NOT real intelligence.
                    </AlertBanner>
                  </div>
                )}

                {providersState.loading ? (
                  <LoadingState label="Loading provider registry..." />
                ) : (
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                    {compatibleProviders.map((p) => (
                      <label
                        key={p.provider_name}
                        className="flex cursor-pointer items-start gap-2 rounded border border-intel-border/70 bg-intel-surface px-2.5 py-2 text-xs"
                      >
                        <input
                          type="checkbox"
                          className="mt-0.5"
                          checked={selectedProviders.includes(p.provider_name)}
                          onChange={() => toggleProvider(p.provider_name)}
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-semibold text-white">{p.display_name}</span>
                            <Badge
                              tone={
                                p.status === "ready"
                                  ? "ok"
                                  : p.status === "not_configured"
                                    ? "warn"
                                    : "neutral"
                              }
                            >
                              {p.status}
                            </Badge>
                          </div>
                          <p className="truncate font-mono text-[10px] text-slate-400">
                            {p.provider_name} • {p.source_type}
                          </p>
                        </div>
                      </label>
                    ))}
                  </div>
                )}
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={runBusy || !targetValue.trim()}
                  className="intel-btn-ghost"
                  onClick={() => void handlePreviewPlan()}
                >
                  Preview Plan
                </button>
                <button
                  type="submit"
                  disabled={runBusy || !targetValue.trim()}
                  className="intel-btn"
                >
                  {runBusy ? "Executing..." : "Execute Investigation"}
                </button>
              </div>
            </form>

            {planResult && (
              <div className="mt-4 rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-xs text-slate-200">
                <p className="font-semibold text-sky-300">
                  Validated Plan: {planResult.identifier_type} →{" "}
                  <span className="font-mono">{planResult.normalized_target}</span>
                </p>
                <p className="mt-1 text-slate-300">
                  Selected providers:{" "}
                  {planResult.providers.map((p) => `${p.provider_name} [${p.status}]`).join(", ") ||
                    "None available"}
                </p>
              </div>
            )}
          </section>

          <section className="intel-card" aria-label="Investigation runs history">
            <h3 className="mb-3 text-base font-semibold text-white">Investigation Runs</h3>
            {runsState.loading ? (
              <LoadingState label="Loading runs..." />
            ) : runsState.error ? (
              <ErrorState message={runsState.error} onRetry={() => void runsState.reload()} />
            ) : !runsState.data || runsState.data.length === 0 ? (
              <EmptyState
                title="No OSINT runs yet"
                description="Use the wizard above to preview a plan and run public intelligence providers."
              />
            ) : (
              <div className="space-y-4">
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-intel-border uppercase text-slate-400">
                        <th className="py-2 pr-3">Run ID</th>
                        <th className="py-2 pr-3">Target</th>
                        <th className="py-2 pr-3">Mode</th>
                        <th className="py-2 pr-3">Status</th>
                        <th className="py-2 pr-3">Started</th>
                        <th className="py-2">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {runsState.data.map((r) => (
                        <tr
                          key={r.run_id}
                          className={`border-b border-intel-border/60 ${
                            activeRun?.run_id === r.run_id ? "bg-intel-panel/60" : ""
                          }`}
                        >
                          <td className="py-2 pr-3 font-mono text-sky-300">{r.run_id}</td>
                          <td className="py-2 pr-3 font-mono text-slate-200">
                            {r.identifier_type}: {r.identifier_value}
                          </td>
                          <td className="py-2 pr-3">
                            {r.use_mock ? (
                              <Badge tone="warn">mock</Badge>
                            ) : (
                              <Badge tone="info">live</Badge>
                            )}
                          </td>
                          <td className="py-2 pr-3">
                            <Badge tone={runStatusTone(r.status)}>{r.status}</Badge>
                          </td>
                          <td className="py-2 pr-3 text-slate-400">{r.started_at}</td>
                          <td className="flex flex-wrap gap-1.5 py-2">
                            <button
                              type="button"
                              className="intel-btn-ghost"
                              onClick={() => setSelectedRunId(r.run_id)}
                            >
                              Inspect
                            </button>
                            <button
                              type="button"
                              className="intel-btn-ghost"
                              disabled={runBusy}
                              onClick={() => void handleRetryRun(r.run_id)}
                            >
                              Retry
                            </button>
                            {!r.completed_at && (
                              <button
                                type="button"
                                className="intel-btn-ghost"
                                onClick={() => void handleCancelRun(r.run_id)}
                              >
                                Cancel
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {activeRun && (
                  <div className="rounded-lg border border-intel-border bg-intel-bg/50 p-4">
                    <h4 className="mb-2 text-sm font-semibold text-white">
                      Provider Executions —{" "}
                      <span className="font-mono text-sky-300">{activeRun.run_id}</span>
                    </h4>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-intel-border uppercase text-slate-400">
                            <th className="py-2 pr-3">Provider</th>
                            <th className="py-2 pr-3">Source</th>
                            <th className="py-2 pr-3">Status</th>
                            <th className="py-2 pr-3">Error Class</th>
                            <th className="py-2 pr-3">Attempts</th>
                            <th className="py-2 pr-3">Duration</th>
                            <th className="py-2 pr-3">Obs</th>
                            <th className="py-2">Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {activeRun.provider_executions.map((ex) => (
                            <tr key={ex.id} className="border-b border-intel-border/50">
                              <td className="py-2 pr-3 font-mono text-white">{ex.provider_name}</td>
                              <td className="py-2 pr-3 text-slate-300">{ex.source_type}</td>
                              <td className="py-2 pr-3">
                                <Badge tone={runStatusTone(ex.status)}>{ex.status}</Badge>
                              </td>
                              <td className="py-2 pr-3 font-mono text-slate-300">
                                {ex.error_class || "none"}
                              </td>
                              <td className="py-2 pr-3 text-slate-300">{ex.attempt_count}</td>
                              <td className="py-2 pr-3 text-slate-300">{ex.duration_ms} ms</td>
                              <td className="py-2 pr-3 text-slate-200">{ex.observation_count}</td>
                              <td className="py-2 text-slate-400">{ex.error_message || "—"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 2: INTELLIGENCE RESULTS & SOURCE INSPECTOR */}
      {tab === "observations" && (
        <section className="intel-card" aria-label="Intelligence observations">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-base font-semibold text-white">Normalized Observations</h3>
            <div className="flex flex-wrap gap-2">
              <input
                type="search"
                className="intel-input w-56"
                placeholder="Filter provider, entity, text..."
                value={obsFilter}
                onChange={(e) => setObsFilter(e.target.value)}
              />
              <select
                className="intel-input w-40"
                value={obsVerifyFilter}
                onChange={(e) => setObsVerifyFilter(e.target.value)}
              >
                <option value="all">All statuses</option>
                <option value="unverified">Unverified</option>
                <option value="verified">Verified</option>
                <option value="rejected">Rejected</option>
              </select>
            </div>
          </div>

          {obsState.loading ? (
            <LoadingState label="Loading observations..." />
          ) : obsState.error ? (
            <ErrorState message={obsState.error} onRetry={() => void obsState.reload()} />
          ) : filteredObservations.length === 0 ? (
            <EmptyState
              title="No observations found"
              description="Run an OSINT investigation or adjust your filter criteria."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-intel-border uppercase text-slate-400">
                    <th className="py-2 pr-3">Provider</th>
                    <th className="py-2 pr-3">Type</th>
                    <th className="py-2 pr-3">Entity</th>
                    <th className="py-2 pr-3">Summary</th>
                    <th className="py-2 pr-3">Source</th>
                    <th className="py-2 pr-3">Confidence</th>
                    <th className="py-2 pr-3">Verification</th>
                    <th className="py-2">Inspect</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredObservations.map((o) => (
                    <tr key={o.id} className="border-b border-intel-border/60">
                      <td className="py-2 pr-3 font-mono text-sky-300">{o.provider_name}</td>
                      <td className="py-2 pr-3 text-slate-300">{o.observation_type}</td>
                      <td className="py-2 pr-3 font-mono text-white">{o.entity_value}</td>
                      <td className="max-w-xs truncate py-2 pr-3 text-slate-300">{o.summary}</td>
                      <td className="py-2 pr-3">
                        <Badge tone={o.source_type === "mock" ? "warn" : "neutral"}>
                          {o.data_status}
                        </Badge>
                      </td>
                      <td className="py-2 pr-3">
                        <Badge tone={confidenceTone(o.confidence)}>{o.confidence}</Badge>
                      </td>
                      <td className="py-2 pr-3">
                        <Badge tone={verifyTone(o.verification_status)}>
                          {o.verification_status}
                        </Badge>
                      </td>
                      <td className="py-2">
                        <button
                          type="button"
                          className="intel-btn-ghost"
                          onClick={() => openInspector(o)}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* TAB 3: EVIDENCE VAULT */}
      {tab === "evidence" && (
        <div className="space-y-6">
          <section className="intel-card" aria-label="Evidence vault artifacts">
            <h3 className="mb-3 text-base font-semibold text-white">Evidence Vault</h3>
            {evidenceState.loading ? (
              <LoadingState label="Loading evidence vault..." />
            ) : evidenceState.error ? (
              <ErrorState
                message={evidenceState.error}
                onRetry={() => void evidenceState.reload()}
              />
            ) : !evidenceState.data || evidenceState.data.length === 0 ? (
              <EmptyState
                title="No evidence artifacts yet"
                description="OSINT run snapshots and manually attached public artifacts are SHA-256 hashed and stored here."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-intel-border uppercase text-slate-400">
                      <th className="py-2 pr-3">Evidence ID</th>
                      <th className="py-2 pr-3">Artifact</th>
                      <th className="py-2 pr-3">Source</th>
                      <th className="py-2 pr-3">Size</th>
                      <th className="py-2 pr-3">SHA-256</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {evidenceState.data.map((ev) => {
                      const vr = verifyResults[ev.evidence_id];
                      return (
                        <tr key={ev.evidence_id} className="border-b border-intel-border/60">
                          <td className="py-2 pr-3 font-mono text-sky-300">{ev.evidence_id}</td>
                          <td className="py-2 pr-3">
                            <p className="font-medium text-white">{ev.artifact_name}</p>
                            <p className="text-[11px] text-slate-400">{ev.artifact_type}</p>
                          </td>
                          <td className="py-2 pr-3 text-slate-300">{ev.source_name}</td>
                          <td className="py-2 pr-3 text-slate-300">{ev.byte_size} B</td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">
                            {ev.sha256_hash.slice(0, 16)}…
                          </td>
                          <td className="py-2 pr-3">
                            <div className="flex flex-wrap gap-1">
                              {ev.is_duplicate && (
                                <Badge tone="warn">
                                  dup: {ev.duplicate_of_evidence_id ?? "yes"}
                                </Badge>
                              )}
                              {vr && "intact" in vr && (
                                <Badge tone={vr.intact ? "ok" : "danger"}>
                                  {vr.intact ? "intact" : "tampered"}
                                </Badge>
                              )}
                              {vr && "error" in vr && <Badge tone="danger">error</Badge>}
                            </div>
                          </td>
                          <td className="flex flex-wrap gap-1.5 py-2">
                            <button
                              type="button"
                              className="intel-btn-ghost"
                              onClick={() => void handleVerifyEvidence(ev.evidence_id)}
                            >
                              Verify SHA-256
                            </button>
                            <a
                              href={evidenceDownloadUrl(caseId, ev.evidence_id)}
                              className="intel-btn-ghost"
                              target="_blank"
                              rel="noreferrer"
                            >
                              Download
                            </a>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="intel-card" aria-label="Add public text evidence">
            <h3 className="mb-3 text-base font-semibold text-white">Attach Public Text Artifact</h3>
            <form onSubmit={(e) => void handleUploadEvidence(e)} className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label htmlFor="ev-name" className="intel-label">
                  Artifact Name
                </label>
                <input
                  id="ev-name"
                  required
                  className="intel-input"
                  placeholder="public-notice.txt"
                  value={evName}
                  onChange={(e) => setEvName(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="ev-type" className="intel-label">
                  Artifact Type
                </label>
                <select
                  id="ev-type"
                  className="intel-input"
                  value={evType}
                  onChange={(e) => setEvType(e.target.value)}
                >
                  <option value="public_note">Public Note</option>
                  <option value="web_extract">Web Extract</option>
                  <option value="raw_response">Raw API Response</option>
                  <option value="header_dump">HTTP/Email Header</option>
                </select>
              </div>
              <div>
                <label htmlFor="ev-source" className="intel-label">
                  Source Name
                </label>
                <input
                  id="ev-source"
                  required
                  className="intel-input"
                  value={evSourceName}
                  onChange={(e) => setEvSourceName(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="ev-url" className="intel-label">
                  Source URL (optional)
                </label>
                <input
                  id="ev-url"
                  className="intel-input"
                  placeholder="https://example.com"
                  value={evSourceUrl}
                  onChange={(e) => setEvSourceUrl(e.target.value)}
                />
              </div>
              <div className="md:col-span-2">
                <label htmlFor="ev-text" className="intel-label">
                  Artifact Content
                </label>
                <textarea
                  id="ev-text"
                  required
                  rows={4}
                  className="intel-input font-mono text-xs"
                  placeholder="Paste public record text to preserve immutably..."
                  value={evText}
                  onChange={(e) => setEvText(e.target.value)}
                />
              </div>
              <div className="md:col-span-2">
                <button type="submit" disabled={evUploading} className="intel-btn">
                  {evUploading ? "Preserving..." : "Preserve Artifact in Vault"}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      {/* TAB 4: ENTITY RELATIONSHIP GRAPH */}
      {tab === "graph" && (
        <section className="intel-card space-y-4" aria-label="Entity relationship graph">
          {graphState.data?.disclaimer && (
            <AlertBanner variant="warn">{graphState.data.disclaimer}</AlertBanner>
          )}

          {graphState.loading ? (
            <LoadingState label="Building entity relationship graph..." />
          ) : graphState.error ? (
            <ErrorState message={graphState.error} onRetry={() => void graphState.reload()} />
          ) : graphLayout.nodes.length === 0 ? (
            <EmptyState
              title="No entities correlated yet"
              description="Run an investigation to populate normalized entities and relationship edges."
            />
          ) : (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
              <div className="overflow-x-auto rounded-lg border border-intel-border bg-intel-bg lg:col-span-2">
                <svg
                  viewBox="0 0 760 440"
                  className="h-[420px] w-full"
                  role="img"
                  aria-label="Entity relationship graph"
                >
                  {graphLayout.edges.map((edge) => {
                    const src = graphLayout.positions.get(edge.source);
                    const dst = graphLayout.positions.get(edge.target);
                    if (!src || !dst) return null;
                    const isPossible = edge.match_strength === "possible_lead";
                    const isSelected = selectedEdge?.id === edge.id;
                    return (
                      <g
                        key={edge.id}
                        className="cursor-pointer"
                        onClick={() => {
                          setSelectedEdge(edge);
                          setSelectedNode(null);
                        }}
                      >
                        <line
                          x1={src.x}
                          y1={src.y}
                          x2={dst.x}
                          y2={dst.y}
                          stroke={isSelected ? "#f8fafc" : isPossible ? "#f59e0b" : "#38bdf8"}
                          strokeWidth={isSelected ? 3 : 1.75}
                          strokeDasharray={isPossible ? "6 4" : undefined}
                          opacity={0.85}
                        />
                        <text
                          x={(src.x + dst.x) / 2}
                          y={(src.y + dst.y) / 2 - 4}
                          fill="#94a3b8"
                          fontSize="9"
                          textAnchor="middle"
                        >
                          {edge.relation_type}
                        </text>
                      </g>
                    );
                  })}

                  {graphLayout.nodes.map((node) => {
                    const pos = graphLayout.positions.get(node.id);
                    if (!pos) return null;
                    const color = ENTITY_COLORS[node.entity_type] ?? "#94a3b8";
                    const isSelected = selectedNode?.id === node.id;
                    return (
                      <g
                        key={node.id}
                        className="cursor-pointer"
                        onClick={() => {
                          setSelectedNode(node);
                          setSelectedEdge(null);
                        }}
                      >
                        <circle
                          cx={pos.x}
                          cy={pos.y}
                          r={isSelected ? 21 : 17}
                          fill="#0f172a"
                          stroke={color}
                          strokeWidth={isSelected ? 3 : 2}
                        />
                        <text
                          x={pos.x}
                          y={pos.y + 3}
                          fill={color}
                          fontSize="8"
                          fontWeight="bold"
                          textAnchor="middle"
                          pointerEvents="none"
                        >
                          {node.entity_type.slice(0, 4).toUpperCase()}
                        </text>
                        <text
                          x={pos.x}
                          y={pos.y + 30}
                          fill="#e2e8f0"
                          fontSize="10"
                          textAnchor="middle"
                          pointerEvents="none"
                        >
                          {node.label.length > 22 ? `${node.label.slice(0, 20)}…` : node.label}
                        </text>
                      </g>
                    );
                  })}
                </svg>
                <div className="flex flex-wrap gap-4 border-t border-intel-border px-3 py-2 text-[11px] text-slate-400">
                  <span>Solid line: confirmed_exact / corroborated</span>
                  <span className="text-amber-300">Dashed line: possible_lead (unconfirmed)</span>
                </div>
              </div>

              <div className="rounded-lg border border-intel-border bg-intel-bg/60 p-4 text-xs">
                <h4 className="mb-2 text-sm font-semibold text-white">Graph Inspector</h4>
                {selectedNode ? (
                  <dl className="space-y-2">
                    <div>
                      <dt className="uppercase text-slate-400">Entity Type</dt>
                      <dd className="text-white">{selectedNode.entity_type}</dd>
                    </div>
                    <div>
                      <dt className="uppercase text-slate-400">Canonical Value</dt>
                      <dd className="break-all font-mono text-sky-300">
                        {selectedNode.canonical_value}
                      </dd>
                    </div>
                    <div>
                      <dt className="uppercase text-slate-400">Observations</dt>
                      <dd className="text-white">{selectedNode.observation_count}</dd>
                    </div>
                    <div>
                      <dt className="uppercase text-slate-400">Providers</dt>
                      <dd className="text-slate-300">
                        {selectedNode.source_providers.join(", ")}
                      </dd>
                    </div>
                    <div>
                      <dt className="uppercase text-slate-400">First / Last Seen</dt>
                      <dd className="text-slate-400">
                        {selectedNode.first_seen_at} / {selectedNode.last_seen_at}
                      </dd>
                    </div>
                  </dl>
                ) : selectedEdge ? (
                  <dl className="space-y-2">
                    <div>
                      <dt className="uppercase text-slate-400">Relationship</dt>
                      <dd className="font-mono text-white">{selectedEdge.relation_type}</dd>
                    </div>
                    <div>
                      <dt className="uppercase text-slate-400">Match Strength</dt>
                      <dd>
                        <Badge
                          tone={
                            selectedEdge.match_strength === "possible_lead" ? "warn" : "info"
                          }
                        >
                          {selectedEdge.match_strength}
                        </Badge>
                      </dd>
                    </div>
                    <div>
                      <dt className="uppercase text-slate-400">Explanation</dt>
                      <dd className="text-slate-200">{selectedEdge.explanation}</dd>
                    </div>
                    <div>
                      <dt className="uppercase text-slate-400">Confidence Rationale</dt>
                      <dd className="text-slate-300">{selectedEdge.confidence_rationale}</dd>
                    </div>
                    <div>
                      <dt className="uppercase text-slate-400">Limitations</dt>
                      <dd className="text-amber-200">{selectedEdge.limitations}</dd>
                    </div>
                    <div>
                      <dt className="uppercase text-slate-400">Providers</dt>
                      <dd className="text-slate-300">
                        {selectedEdge.supporting_providers.join(", ")}
                      </dd>
                    </div>
                  </dl>
                ) : (
                  <p className="text-slate-400">
                    Click any node or edge to inspect provenance, rationale, and limitations.
                  </p>
                )}
              </div>
            </div>
          )}
        </section>
      )}

      {/* TAB 5: TIMELINE */}
      {tab === "timeline" && (
        <section className="intel-card" aria-label="Investigation timeline">
          <h3 className="mb-3 text-base font-semibold text-white">Chronological Timeline</h3>
          {timelineState.loading ? (
            <LoadingState label="Loading timeline..." />
          ) : timelineState.error ? (
            <ErrorState
              message={timelineState.error}
              onRetry={() => void timelineState.reload()}
            />
          ) : !timelineState.data || timelineState.data.events.length === 0 ? (
            <EmptyState
              title="No timeline events"
              description="Timeline events are automatically generated from investigation runs and observations."
            />
          ) : (
            <ol className="space-y-3 border-l border-intel-border pl-4">
              {timelineState.data.events.map((ev) => (
                <li key={ev.id} className="relative rounded-lg border border-intel-border/70 bg-intel-bg/50 p-3">
                  <div className="mb-1 flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono text-sky-300">{ev.event_time}</span>
                    <Badge tone="neutral">{ev.event_type}</Badge>
                    <Badge tone={confidenceTone(ev.confidence)}>{ev.confidence}</Badge>
                    <span className="text-slate-400">via {ev.source_name}</span>
                  </div>
                  <p className="text-xs text-slate-200">{ev.summary}</p>
                </li>
              ))}
            </ol>
          )}
        </section>
      )}

      {/* TAB 6: REPORTS */}
      {tab === "reports" && (
        <section className="intel-card space-y-4" aria-label="Export investigation reports">
          <div>
            <h3 className="text-base font-semibold text-white">Evidence-Linked Reports</h3>
            <p className="text-xs text-slate-400">
              Exports are generated server-side from persisted case records, observations, SHA-256
              evidence hashes, entity relationships, timeline events, and documented limitations.
            </p>
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-intel-border bg-intel-bg/60 p-3">
              <p className="text-[11px] uppercase text-slate-400">Runs</p>
              <p className="text-xl font-bold text-white">{runsState.data?.length ?? 0}</p>
            </div>
            <div className="rounded-lg border border-intel-border bg-intel-bg/60 p-3">
              <p className="text-[11px] uppercase text-slate-400">Observations</p>
              <p className="text-xl font-bold text-white">{obsState.data?.length ?? 0}</p>
            </div>
            <div className="rounded-lg border border-intel-border bg-intel-bg/60 p-3">
              <p className="text-[11px] uppercase text-slate-400">Evidence Items</p>
              <p className="text-xl font-bold text-white">{evidenceState.data?.length ?? 0}</p>
            </div>
            <div className="rounded-lg border border-intel-border bg-intel-bg/60 p-3">
              <p className="text-[11px] uppercase text-slate-400">Graph Entities</p>
              <p className="text-xl font-bold text-white">{graphState.data?.nodes.length ?? 0}</p>
            </div>
          </div>
          <div className="flex flex-wrap gap-3">
            <a
              href={reportDownloadUrl(caseId, "json")}
              className="intel-btn"
              target="_blank"
              rel="noreferrer"
            >
              Download JSON Report
            </a>
            <a
              href={reportDownloadUrl(caseId, "pdf")}
              className="intel-btn-ghost"
              target="_blank"
              rel="noreferrer"
            >
              Download PDF Report
            </a>
          </div>
        </section>
      )}

      {/* Observation Source & Confidence Inspector Modal */}
      <Modal
        open={Boolean(activeObs)}
        title={activeObs ? `Observation Inspector — ${activeObs.provider_name}` : "Inspector"}
        onClose={() => setActiveObs(null)}
      >
        {activeObs && (
          <div className="max-h-[75vh] space-y-4 overflow-y-auto text-xs">
            <div className="flex flex-wrap gap-1.5">
              <Badge tone={confidenceTone(activeObs.confidence)}>{activeObs.confidence}</Badge>
              <Badge tone={verifyTone(activeObs.verification_status)}>
                {activeObs.verification_status}
              </Badge>
              <Badge tone={activeObs.source_type === "mock" ? "warn" : "neutral"}>
                {activeObs.source_type} / {activeObs.data_status}
              </Badge>
              <Badge tone="neutral">{activeObs.freshness_status}</Badge>
            </div>

            <dl className="space-y-2">
              <div>
                <dt className="uppercase text-slate-400">Entity</dt>
                <dd className="font-mono text-white">
                  {activeObs.entity_type}: {activeObs.entity_value}
                </dd>
              </div>
              <div>
                <dt className="uppercase text-slate-400">Summary</dt>
                <dd className="text-slate-200">{activeObs.summary}</dd>
              </div>
              <div>
                <dt className="uppercase text-slate-400">Source Reference</dt>
                <dd className="break-all text-sky-300">{activeObs.source_url || activeObs.source_name}</dd>
              </div>
              <div>
                <dt className="uppercase text-slate-400">Confidence Rationale</dt>
                <dd className="text-slate-300">{activeObs.confidence_rationale}</dd>
              </div>
              <div>
                <dt className="uppercase text-slate-400">Limitations</dt>
                <dd className="text-amber-200">{activeObs.limitations}</dd>
              </div>
              <div>
                <dt className="uppercase text-slate-400">Evidence SHA-256</dt>
                <dd className="break-all font-mono text-[11px] text-slate-300">
                  {activeObs.evidence_sha256}
                </dd>
              </div>
            </dl>

            <div>
              <p className="mb-1 uppercase text-slate-400">Normalized Data</p>
              <pre className="max-h-40 overflow-auto rounded bg-intel-bg p-2 font-mono text-[11px] text-emerald-200">
                {JSON.stringify(activeObs.normalized, null, 2)}
              </pre>
            </div>
            <div>
              <p className="mb-1 uppercase text-slate-400">Raw Provider Payload</p>
              <pre className="max-h-40 overflow-auto rounded bg-intel-bg p-2 font-mono text-[11px] text-slate-300">
                {JSON.stringify(activeObs.raw_payload, null, 2)}
              </pre>
            </div>

            <form
              onSubmit={(e) => void handleVerifyObservation(e)}
              className="space-y-2 border-t border-intel-border pt-3"
            >
              <p className="font-semibold text-white">Analyst Verification</p>
              <div className="flex flex-wrap gap-2">
                <select
                  className="intel-input w-40"
                  value={verifyStatus}
                  onChange={(e) =>
                    setVerifyStatus(e.target.value as "verified" | "rejected" | "unverified")
                  }
                >
                  <option value="verified">Verified</option>
                  <option value="rejected">Rejected</option>
                  <option value="unverified">Unverified</option>
                </select>
                <input
                  type="text"
                  className="intel-input flex-1"
                  placeholder="Optional analyst rationale note..."
                  value={verifyNote}
                  onChange={(e) => setVerifyNote(e.target.value)}
                />
                <button type="submit" disabled={verifyBusy} className="intel-btn">
                  {verifyBusy ? "Saving..." : "Save Review"}
                </button>
              </div>
            </form>
          </div>
        )}
      </Modal>
    </div>
  );
}
