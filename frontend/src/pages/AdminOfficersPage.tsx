import { useState } from "react";
import {
  listOfficers,
  reactivateOfficer,
  revokeOfficerSessions,
  suspendOfficer,
  updateOfficerRole,
} from "../api/admin";
import { useAuth } from "../auth/AuthContext";
import { AlertBanner } from "../components/AlertBanner";
import { Badge } from "../components/Badge";
import { Modal } from "../components/Modal";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { useAsync } from "../hooks/useAsync";
import type { AccountStatus, OfficerProfile, Role } from "../types/api";

export function AdminOfficersPage() {
  const { officer: me, hasPermission } = useAuth();
  const canManageRoles = hasPermission("admin:officers:manage_roles");
  const canSuspend = hasPermission("admin:officers:suspend");
  const canRevoke = hasPermission("admin:sessions:revoke");

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<AccountStatus | "">("");

  const officers = useAsync(
    () => listOfficers({ search, account_status: statusFilter }),
    [search, statusFilter],
  );

  const [msg, setMsg] = useState<{ variant: "ok" | "danger"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const [roleTarget, setRoleTarget] = useState<OfficerProfile | null>(null);
  const [nextRole, setNextRole] = useState<Role>("investigating_officer");
  const [roleReason, setRoleReason] = useState("");

  const [suspendTarget, setSuspendTarget] = useState<OfficerProfile | null>(null);
  const [suspendReason, setSuspendReason] = useState("");

  const [reactivateTarget, setReactivateTarget] = useState<OfficerProfile | null>(null);
  const [reactivateReason, setReactivateReason] = useState("");

  const roleChoices: Role[] =
    me?.role === "super_admin"
      ? ["investigating_officer", "senior_officer", "auditor", "admin", "super_admin"]
      : ["investigating_officer", "senior_officer", "auditor"];

  const submitRole = async () => {
    if (!roleTarget) return;
    setBusy(true);
    setMsg(null);
    try {
      const updated = await updateOfficerRole(roleTarget.id, {
        role: nextRole,
        reason: roleReason.trim(),
      });
      setMsg({
        variant: "ok",
        text: `Updated ${updated.full_name} to role '${updated.role}'. Active sessions revoked.`,
      });
      setRoleTarget(null);
      setRoleReason("");
      await officers.reload();
    } catch (err) {
      setMsg({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to update role.",
      });
    } finally {
      setBusy(false);
    }
  };

  const submitSuspend = async () => {
    if (!suspendTarget) return;
    setBusy(true);
    setMsg(null);
    try {
      await suspendOfficer(suspendTarget.id, suspendReason.trim());
      setMsg({
        variant: "ok",
        text: `Suspended ${suspendTarget.full_name} and revoked active sessions.`,
      });
      setSuspendTarget(null);
      setSuspendReason("");
      await officers.reload();
    } catch (err) {
      setMsg({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to suspend officer.",
      });
    } finally {
      setBusy(false);
    }
  };

  const submitReactivate = async () => {
    if (!reactivateTarget) return;
    setBusy(true);
    setMsg(null);
    try {
      await reactivateOfficer(reactivateTarget.id, reactivateReason.trim());
      setMsg({ variant: "ok", text: `Reactivated ${reactivateTarget.full_name}.` });
      setReactivateTarget(null);
      setReactivateReason("");
      await officers.reload();
    } catch (err) {
      setMsg({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to reactivate officer.",
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (target: OfficerProfile) => {
    setBusy(true);
    setMsg(null);
    try {
      const res = await revokeOfficerSessions(target.id);
      setMsg({
        variant: "ok",
        text: `Revoked ${res.revoked_sessions} active session(s) for ${target.full_name}.`,
      });
    } catch (err) {
      setMsg({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to revoke sessions.",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      {msg && <AlertBanner variant={msg.variant}>{msg.text}</AlertBanner>}

      <div className="intel-card">
        <div className="mb-4 flex flex-wrap items-end gap-3">
          <div className="min-w-[200px] flex-1">
            <label htmlFor="officer-search" className="intel-label">
              Search Officer ID, Name, or Email
            </label>
            <input
              id="officer-search"
              type="search"
              className="intel-input"
              placeholder="CIA-OFF-2026-..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="officer-status" className="intel-label">
              Account Status
            </label>
            <select
              id="officer-status"
              className="intel-input"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as AccountStatus | "")}
            >
              <option value="">All Statuses</option>
              <option value="approved">Approved</option>
              <option value="pending">Pending</option>
              <option value="suspended">Suspended</option>
              <option value="rejected">Rejected</option>
            </select>
          </div>
          <button type="button" className="intel-btn-ghost" onClick={() => void officers.reload()}>
            Refresh
          </button>
        </div>

        {officers.loading ? (
          <LoadingState label="Loading officer directory..." />
        ) : officers.error ? (
          <ErrorState message={officers.error} onRetry={() => void officers.reload()} />
        ) : !officers.data || officers.data.length === 0 ? (
          <EmptyState title="No officers found" description="Try clearing the search or status filter." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-intel-border text-xs uppercase text-slate-400">
                  <th className="py-2 pr-3">Officer ID</th>
                  <th className="py-2 pr-3">Name / Email</th>
                  <th className="py-2 pr-3">Role</th>
                  <th className="py-2 pr-3">Department</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Controls</th>
                </tr>
              </thead>
              <tbody>
                {officers.data.map((o) => {
                  const isSelf = me?.id === o.id;
                  return (
                    <tr key={o.id} className="border-b border-intel-border/60">
                      <td className="py-2.5 pr-3 font-mono text-xs text-sky-300">
                        {o.officer_id ?? "—"}
                      </td>
                      <td className="py-2.5 pr-3">
                        <p className="font-medium text-white">{o.full_name}</p>
                        <p className="text-xs text-slate-400">{o.email}</p>
                      </td>
                      <td className="py-2.5 pr-3 text-xs text-slate-200">{o.role}</td>
                      <td className="py-2.5 pr-3 text-xs text-slate-300">{o.department}</td>
                      <td className="py-2.5 pr-3">
                        <Badge
                          tone={
                            o.account_status === "approved"
                              ? "ok"
                              : o.account_status === "pending"
                                ? "warn"
                                : "danger"
                          }
                        >
                          {o.account_status}
                        </Badge>
                      </td>
                      <td className="py-2.5">
                        <div className="flex flex-wrap gap-1.5">
                          {canManageRoles &&
                            !isSelf &&
                            (o.account_status === "approved" ||
                              o.account_status === "suspended") && (
                              <button
                                type="button"
                                className="intel-btn-ghost"
                                onClick={() => {
                                  setRoleTarget(o);
                                  setNextRole(o.role);
                                  setRoleReason("");
                                }}
                              >
                                Role
                              </button>
                            )}
                          {canSuspend && !isSelf && o.account_status === "approved" && (
                            <button
                              type="button"
                              className="intel-btn-danger"
                              onClick={() => {
                                setSuspendTarget(o);
                                setSuspendReason("");
                              }}
                            >
                              Suspend
                            </button>
                          )}
                          {canSuspend && o.account_status === "suspended" && o.officer_id && (
                            <button
                              type="button"
                              className="intel-btn-ok"
                              onClick={() => {
                                setReactivateTarget(o);
                                setReactivateReason("");
                              }}
                            >
                              Reactivate
                            </button>
                          )}
                          {canRevoke && (
                            <button
                              type="button"
                              disabled={busy}
                              className="intel-btn-ghost"
                              onClick={() => void handleRevoke(o)}
                            >
                              Revoke Sessions
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <Modal
        open={Boolean(roleTarget)}
        title={roleTarget ? `Update Role — ${roleTarget.full_name}` : "Update Role"}
        onClose={() => setRoleTarget(null)}
      >
        <div className="space-y-3">
          <div>
            <label htmlFor="edit-role" className="intel-label">
              New Role
            </label>
            <select
              id="edit-role"
              className="intel-input"
              value={nextRole}
              onChange={(e) => setNextRole(e.target.value as Role)}
            >
              {roleChoices.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="edit-role-reason" className="intel-label">
              Justification (min 3 chars)
            </label>
            <input
              id="edit-role-reason"
              type="text"
              minLength={3}
              required
              className="intel-input"
              value={roleReason}
              onChange={(e) => setRoleReason(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="intel-btn-ghost" onClick={() => setRoleTarget(null)}>
              Cancel
            </button>
            <button
              type="button"
              disabled={busy || roleReason.trim().length < 3}
              className="intel-btn"
              onClick={() => void submitRole()}
            >
              Save Role &amp; Revoke Sessions
            </button>
          </div>
        </div>
      </Modal>

      <Modal
        open={Boolean(suspendTarget)}
        title={suspendTarget ? `Suspend ${suspendTarget.full_name}` : "Suspend Officer"}
        onClose={() => setSuspendTarget(null)}
      >
        <div className="space-y-3">
          <div>
            <label htmlFor="suspend-reason" className="intel-label">
              Suspension Reason (min 5 chars)
            </label>
            <textarea
              id="suspend-reason"
              rows={3}
              minLength={5}
              required
              className="intel-input"
              value={suspendReason}
              onChange={(e) => setSuspendReason(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="intel-btn-ghost" onClick={() => setSuspendTarget(null)}>
              Cancel
            </button>
            <button
              type="button"
              disabled={busy || suspendReason.trim().length < 5}
              className="intel-btn-danger"
              onClick={() => void submitSuspend()}
            >
              Confirm Suspension
            </button>
          </div>
        </div>
      </Modal>

      <Modal
        open={Boolean(reactivateTarget)}
        title={reactivateTarget ? `Reactivate ${reactivateTarget.full_name}` : "Reactivate Officer"}
        onClose={() => setReactivateTarget(null)}
      >
        <div className="space-y-3">
          <div>
            <label htmlFor="reactivate-reason" className="intel-label">
              Reactivation Justification (min 5 chars)
            </label>
            <textarea
              id="reactivate-reason"
              rows={3}
              minLength={5}
              required
              className="intel-input"
              value={reactivateReason}
              onChange={(e) => setReactivateReason(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              className="intel-btn-ghost"
              onClick={() => setReactivateTarget(null)}
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={busy || reactivateReason.trim().length < 5}
              className="intel-btn-ok"
              onClick={() => void submitReactivate()}
            >
              Confirm Reactivation
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
