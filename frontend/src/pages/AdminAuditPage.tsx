import { useState } from "react";
import { getAuditLogs, verifyAuditChain } from "../api/admin";
import { useAuth } from "../auth/AuthContext";
import { AlertBanner } from "../components/AlertBanner";
import { Badge } from "../components/Badge";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { useAsync } from "../hooks/useAsync";
import type { AuditVerifyResponse } from "../types/api";

export function AdminAuditPage() {
  const { hasPermission } = useAuth();
  const canVerify = hasPermission("admin:audit:verify");

  const [severity, setSeverity] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResponse | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);

  const logs = useAsync(
    () => getAuditLogs({ limit: 100, severity, action: actionFilter }),
    [severity, actionFilter],
  );

  const runVerify = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const result = await verifyAuditChain();
      setVerifyResult(result);
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : "Verification failed.");
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-5">
      <section className="intel-card flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white">
            Cryptographic Audit Log Integrity (SHA-256 Chain)
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Recomputes every hash link from seq=1 to detect tampering, reordering, or truncation.
          </p>
        </div>
        {canVerify && (
          <button
            type="button"
            disabled={verifying}
            className="intel-btn-ok"
            onClick={() => void runVerify()}
          >
            {verifying ? "Verifying..." : "Verify Integrity"}
          </button>
        )}
      </section>

      {verifyError && <AlertBanner variant="danger">{verifyError}</AlertBanner>}
      {verifyResult && (
        <AlertBanner
          variant={verifyResult.valid ? "ok" : "danger"}
          title={verifyResult.valid ? "Audit Chain Intact" : "Tampering Detected"}
        >
          {verifyResult.valid
            ? `Verified ${verifyResult.total_entries} entries intact.`
            : `Broken at seq=${verifyResult.broken_at_seq}: ${verifyResult.detail}`}
          {verifyResult.details?.seq_gaps_detected &&
            verifyResult.details.seq_gaps_detected.length > 0 && (
              <span className="ml-2 font-semibold">
                Sequence gaps: {verifyResult.details.seq_gaps_detected.join(", ")}
              </span>
            )}
        </AlertBanner>
      )}

      <section className="intel-card">
        <div className="mb-4 flex flex-wrap items-end gap-3">
          <div className="min-w-[180px] flex-1">
            <label htmlFor="audit-action" className="intel-label">
              Action Filter
            </label>
            <input
              id="audit-action"
              type="search"
              className="intel-input"
              placeholder="admin.officer_approved"
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="audit-severity" className="intel-label">
              Severity
            </label>
            <select
              id="audit-severity"
              className="intel-input"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
            >
              <option value="">All Severities</option>
              <option value="info">Info</option>
              <option value="warning">Warning</option>
              <option value="security_alert">Security Alert</option>
            </select>
          </div>
          <button type="button" className="intel-btn-ghost" onClick={() => void logs.reload()}>
            Refresh
          </button>
        </div>

        {logs.loading ? (
          <LoadingState label="Loading audit logs..." />
        ) : logs.error ? (
          <ErrorState message={logs.error} onRetry={() => void logs.reload()} />
        ) : !logs.data || logs.data.length === 0 ? (
          <EmptyState title="No audit entries" description="No entries match the current filter." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-intel-border uppercase text-slate-400">
                  <th className="py-2 pr-3">Seq</th>
                  <th className="py-2 pr-3">Timestamp (UTC)</th>
                  <th className="py-2 pr-3">Officer ID</th>
                  <th className="py-2 pr-3">Action</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2">Hash Prefix</th>
                </tr>
              </thead>
              <tbody>
                {logs.data.map((entry) => (
                  <tr key={entry.event_id} className="border-b border-intel-border/60">
                    <td className="py-2 pr-3 font-mono text-slate-300">{entry.seq}</td>
                    <td className="py-2 pr-3 whitespace-nowrap text-slate-400">{entry.timestamp}</td>
                    <td className="py-2 pr-3 font-mono text-sky-300">
                      {entry.actor_officer_id ?? "—"}
                    </td>
                    <td className="py-2 pr-3 font-medium text-slate-200">{entry.action}</td>
                    <td className="py-2 pr-3">
                      <Badge
                        tone={
                          entry.severity === "security_alert"
                            ? "danger"
                            : entry.severity === "warning"
                              ? "warn"
                              : "info"
                        }
                      >
                        {entry.severity}
                      </Badge>
                    </td>
                    <td className="py-2 font-mono text-slate-400">
                      {entry.entry_hash.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
