import { useState } from "react";
import { approveOfficer, getAdminOverview, listOfficers, rejectOfficer } from "../api/admin";
import { useAuth } from "../auth/AuthContext";
import { AlertBanner } from "../components/AlertBanner";
import { Badge } from "../components/Badge";
import { Modal } from "../components/Modal";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { useAsync } from "../hooks/useAsync";
import type { OfficerProfile, Role } from "../types/api";

export function AdminOverviewPage() {
  const { officer, hasPermission } = useAuth();
  const canApprove = hasPermission("admin:officers:approve");

  const overview = useAsync(() => getAdminOverview(), []);
  const pending = useAsync(() => listOfficers({ account_status: "pending" }), []);

  const [actionMsg, setActionMsg] = useState<{ variant: "ok" | "danger"; text: string } | null>(
    null,
  );
  const [approving, setApproving] = useState<OfficerProfile | null>(null);
  const [approveRole, setApproveRole] = useState<Role>("investigating_officer");
  const [verifyNote, setVerifyNote] = useState("Verified official credentials");
  const [rejecting, setRejecting] = useState<OfficerProfile | null>(null);
  const [rejectReason, setRejectReason] = useState("");
  const [busy, setBusy] = useState(false);

  const reloadAll = async () => {
    await Promise.all([overview.reload(), pending.reload()]);
  };

  const confirmApprove = async () => {
    if (!approving) return;
    setBusy(true);
    setActionMsg(null);
    try {
      const updated = await approveOfficer(approving.id, {
        role: approveRole,
        verification_note: verifyNote.trim(),
      });
      setActionMsg({
        variant: "ok",
        text: `Approved ${updated.full_name} with permanent Officer ID ${updated.officer_id}.`,
      });
      setApproving(null);
      await reloadAll();
    } catch (err) {
      setActionMsg({
        variant: "danger",
        text: err instanceof Error ? err.message : "Approval failed.",
      });
    } finally {
      setBusy(false);
    }
  };

  const confirmReject = async () => {
    if (!rejecting) return;
    setBusy(true);
    setActionMsg(null);
    try {
      await rejectOfficer(rejecting.id, rejectReason.trim());
      setActionMsg({ variant: "ok", text: `Rejected registration for ${rejecting.email}.` });
      setRejecting(null);
      setRejectReason("");
      await reloadAll();
    } catch (err) {
      setActionMsg({
        variant: "danger",
        text: err instanceof Error ? err.message : "Rejection failed.",
      });
    } finally {
      setBusy(false);
    }
  };

  const roleChoices: Role[] =
    officer?.role === "super_admin"
      ? ["investigating_officer", "senior_officer", "auditor", "admin", "super_admin"]
      : ["investigating_officer", "senior_officer", "auditor"];

  return (
    <div className="space-y-6">
      {actionMsg && <AlertBanner variant={actionMsg.variant}>{actionMsg.text}</AlertBanner>}

      <section aria-label="Live operational metrics">
        {overview.loading ? (
          <LoadingState label="Loading live metrics..." />
        ) : overview.error ? (
          <ErrorState message={overview.error} onRetry={() => void overview.reload()} />
        ) : overview.data ? (
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            {[
              ["Total Officers", overview.data.total_officers],
              ["Approved", overview.data.approved_officers],
              ["Pending Approvals", overview.data.pending_approvals],
              ["Suspended", overview.data.suspended_accounts],
              ["Investigations", overview.data.total_investigations],
              ["Active Sessions", overview.data.active_sessions],
              ["Security Alerts", overview.data.security_alerts],
              ["Rejected", overview.data.rejected_accounts],
            ].map(([label, value]) => (
              <div key={String(label)} className="intel-card">
                <p className="text-xs uppercase tracking-wider text-slate-400">{label}</p>
                <p className="mt-1 text-2xl font-bold text-white">{value}</p>
              </div>
            ))}
          </div>
        ) : null}
      </section>

      <section className="intel-card" aria-label="Pending approval queue">
        <div className="mb-4 flex items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-white">Pending Officer Approval Queue</h2>
          <button type="button" className="intel-btn-ghost" onClick={() => void reloadAll()}>
            Refresh
          </button>
        </div>

        {pending.loading ? (
          <LoadingState label="Loading pending queue..." />
        ) : pending.error ? (
          <ErrorState message={pending.error} onRetry={() => void pending.reload()} />
        ) : !pending.data || pending.data.length === 0 ? (
          <EmptyState
            title="No pending registrations"
            description="New email or Google OAuth sign-ups will appear here for offline credential verification."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-intel-border text-xs uppercase text-slate-400">
                  <th className="py-2 pr-3">Name</th>
                  <th className="py-2 pr-3">Email</th>
                  <th className="py-2 pr-3">Department</th>
                  <th className="py-2 pr-3">Provider</th>
                  <th className="py-2">Actions</th>
                </tr>
              </thead>
              <tbody>
                {pending.data.map((o) => (
                  <tr key={o.id} className="border-b border-intel-border/60">
                    <td className="py-2.5 pr-3 font-medium text-white">{o.full_name}</td>
                    <td className="py-2.5 pr-3 text-slate-300">{o.email}</td>
                    <td className="py-2.5 pr-3 text-slate-300">{o.department}</td>
                    <td className="py-2.5 pr-3">
                      <Badge tone="info">{o.auth_provider}</Badge>
                    </td>
                    <td className="py-2.5">
                      {canApprove ? (
                        <div className="flex flex-wrap gap-2">
                          <button
                            type="button"
                            className="intel-btn-ok"
                            onClick={() => {
                              setApproving(o);
                              setApproveRole("investigating_officer");
                              setVerifyNote("Verified official credentials");
                            }}
                          >
                            Approve &amp; Issue ID
                          </button>
                          <button
                            type="button"
                            className="intel-btn-danger"
                            onClick={() => {
                              setRejecting(o);
                              setRejectReason("");
                            }}
                          >
                            Reject
                          </button>
                        </div>
                      ) : (
                        <span className="text-xs text-slate-500">Read-only</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Modal
        open={Boolean(approving)}
        title={approving ? `Approve ${approving.full_name}` : "Approve Officer"}
        onClose={() => setApproving(null)}
      >
        <div className="space-y-3">
          <div>
            <label htmlFor="approve-role" className="intel-label">
              Assigned Role
            </label>
            <select
              id="approve-role"
              className="intel-input"
              value={approveRole}
              onChange={(e) => setApproveRole(e.target.value as Role)}
            >
              {roleChoices.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="approve-note" className="intel-label">
              Offline Verification Reference (min 5 chars)
            </label>
            <input
              id="approve-note"
              type="text"
              minLength={5}
              required
              className="intel-input"
              value={verifyNote}
              onChange={(e) => setVerifyNote(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="intel-btn-ghost" onClick={() => setApproving(null)}>
              Cancel
            </button>
            <button
              type="button"
              disabled={busy || verifyNote.trim().length < 5}
              className="intel-btn-ok"
              onClick={() => void confirmApprove()}
            >
              {busy ? "Approving..." : "Confirm Approval"}
            </button>
          </div>
        </div>
      </Modal>

      <Modal
        open={Boolean(rejecting)}
        title={rejecting ? `Reject ${rejecting.full_name}` : "Reject Officer"}
        onClose={() => setRejecting(null)}
      >
        <div className="space-y-3">
          <div>
            <label htmlFor="reject-reason" className="intel-label">
              Rejection Reason (min 5 chars)
            </label>
            <textarea
              id="reject-reason"
              rows={3}
              required
              minLength={5}
              className="intel-input"
              placeholder="Unable to verify official credentials..."
              value={rejectReason}
              onChange={(e) => setRejectReason(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="intel-btn-ghost" onClick={() => setRejecting(null)}>
              Cancel
            </button>
            <button
              type="button"
              disabled={busy || rejectReason.trim().length < 5}
              className="intel-btn-danger"
              onClick={() => void confirmReject()}
            >
              {busy ? "Rejecting..." : "Confirm Rejection"}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
