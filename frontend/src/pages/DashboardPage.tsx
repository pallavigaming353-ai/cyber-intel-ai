import { useAuth } from "../auth/AuthContext";
import { getHealth } from "../api/auth";
import { AlertBanner } from "../components/AlertBanner";
import { Badge } from "../components/Badge";
import { useAsync } from "../hooks/useAsync";

export function DashboardPage() {
  const { officer } = useAuth();
  const health = useAsync(() => getHealth(), []);

  if (!officer) return null;

  const isPending = officer.account_status === "pending";
  const isRejected = officer.account_status === "rejected";
  const isSuspended = officer.account_status === "suspended";

  return (
    <div className="space-y-5">
      {isPending && (
        <AlertBanner variant="warn" title="Account Pending Administrative Verification">
          Your registration is recorded. Intelligence modules and case creation remain locked until
          an authorised Administrator verifies your official credentials and issues your permanent
          Officer ID (<code>CIA-OFF-YYYY-NNNNNN</code>).
        </AlertBanner>
      )}
      {isRejected && (
        <AlertBanner variant="danger" title="Registration Rejected">
          {officer.rejection_reason ?? "Contact your Cyber Nodal Administrator for details."}
        </AlertBanner>
      )}
      {isSuspended && (
        <AlertBanner variant="danger" title="Account Suspended">
          Access has been revoked. Contact your Cyber Nodal Administrator.
        </AlertBanner>
      )}

      <div className="intel-card">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-white">Officer Profile</h2>
          <Badge
            tone={
              officer.account_status === "approved"
                ? "ok"
                : officer.account_status === "pending"
                  ? "warn"
                  : "danger"
            }
          >
            {officer.account_status}
          </Badge>
        </div>

        <dl className="grid grid-cols-1 gap-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
          <div>
            <dt className="text-xs uppercase tracking-wider text-slate-400">Full Name</dt>
            <dd className="mt-1 font-medium text-white">{officer.full_name}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-wider text-slate-400">Permanent Officer ID</dt>
            <dd className="mt-1 font-mono text-sky-300">
              {officer.officer_id ?? "Not yet assigned"}
            </dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-wider text-slate-400">Role</dt>
            <dd className="mt-1 font-medium text-white">{officer.role.replace(/_/g, " ")}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-wider text-slate-400">Official Email</dt>
            <dd className="mt-1 text-slate-200">{officer.email}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-wider text-slate-400">Department</dt>
            <dd className="mt-1 text-slate-200">{officer.department}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-wider text-slate-400">Jurisdiction</dt>
            <dd className="mt-1 text-slate-200">{officer.jurisdiction}</dd>
          </div>
        </dl>

        <div className="mt-5 border-t border-intel-border pt-4">
          <p className="mb-2 text-xs uppercase tracking-wider text-slate-400">
            Granted Permissions
          </p>
          {officer.permissions.length === 0 ? (
            <p className="text-xs text-slate-500">None (awaiting administrator approval).</p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {officer.permissions.map((perm) => (
                <Badge key={perm} tone="info">
                  {perm}
                </Badge>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="intel-card">
        <h2 className="mb-2 text-sm font-semibold text-white">Live Service Status</h2>
        {health.loading ? (
          <p className="text-xs text-slate-400">Checking backend health...</p>
        ) : health.error ? (
          <p className="text-xs text-red-300">{health.error}</p>
        ) : health.data ? (
          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
            <Badge tone="ok">{health.data.status}</Badge>
            <span>Service: {health.data.service}</span>
            <span>Phase: {health.data.phase}</span>
            {health.data.database_dialect && <span>Database: {health.data.database_dialect}</span>}
          </div>
        ) : null}
      </div>
    </div>
  );
}
