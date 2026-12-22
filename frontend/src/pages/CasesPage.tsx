import { useState, type FormEvent } from "react";
import {
  createInvestigation,
  listInvestigations,
  shareInvestigation,
  updateInvestigation,
} from "../api/investigations";
import { useAuth } from "../auth/AuthContext";
import { AlertBanner } from "../components/AlertBanner";
import { Badge } from "../components/Badge";
import { Modal } from "../components/Modal";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { useAsync } from "../hooks/useAsync";
import type { CaseStatus, IdentifierType, InvestigationRecord } from "../types/api";

const IDENTIFIER_OPTIONS: Array<{ value: IdentifierType; label: string }> = [
  { value: "phone", label: "Phone Number" },
  { value: "email", label: "Email Address" },
  { value: "username", label: "Username" },
  { value: "domain", label: "Website / Domain" },
  { value: "ip_address", label: "Public IP Address" },
  { value: "social_url", label: "Social Profile URL" },
  { value: "other", label: "Other" },
];

const STATUS_TONE: Record<CaseStatus, "info" | "ok" | "warn" | "neutral"> = {
  open: "info",
  in_progress: "warn",
  closed: "ok",
  archived: "neutral",
};

export function CasesPage({
  onOpenWorkspace,
}: {
  onOpenWorkspace?: (record: InvestigationRecord) => void;
}) {
  const { officer, hasPermission } = useAuth();
  const canCreate = hasPermission("investigations:create");
  const cases = useAsync(() => listInvestigations(), []);

  const [caseRef, setCaseRef] = useState("");
  const [title, setTitle] = useState("");
  const [identifierType, setIdentifierType] = useState<IdentifierType>("domain");
  const [identifierValue, setIdentifierValue] = useState("");
  const [lawfulPurpose, setLawfulPurpose] = useState("");
  const [creating, setCreating] = useState(false);
  const [formMsg, setFormMsg] = useState<{ variant: "ok" | "danger"; text: string } | null>(null);

  const [selected, setSelected] = useState<InvestigationRecord | null>(null);
  const [editStatus, setEditStatus] = useState<CaseStatus>("open");
  const [shareIdsRaw, setShareIdsRaw] = useState("");
  const [modalMsg, setModalMsg] = useState<{ variant: "ok" | "danger"; text: string } | null>(null);
  const [modalBusy, setModalBusy] = useState(false);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setFormMsg(null);
    setCreating(true);
    try {
      const created = await createInvestigation({
        case_reference: caseRef.trim(),
        title: title.trim(),
        identifier_type: identifierType,
        identifier_value: identifierValue.trim(),
        lawful_purpose: lawfulPurpose.trim(),
      });
      setFormMsg({ variant: "ok", text: `Case ${created.case_id} created and audit-logged.` });
      setCaseRef("");
      setTitle("");
      setIdentifierValue("");
      setLawfulPurpose("");
      await cases.reload();
    } catch (err) {
      setFormMsg({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to create investigation.",
      });
    } finally {
      setCreating(false);
    }
  };

  const openCase = (record: InvestigationRecord) => {
    setSelected(record);
    setEditStatus(record.status);
    setShareIdsRaw(record.shared_with.join(", "));
    setModalMsg(null);
  };

  const canModifySelected =
    selected &&
    officer &&
    canCreate &&
    (selected.owner_user_id === officer.id || officer.role === "super_admin");

  const handleUpdateStatus = async () => {
    if (!selected) return;
    setModalBusy(true);
    setModalMsg(null);
    try {
      const updated = await updateInvestigation(selected.case_id, { status: editStatus });
      setSelected(updated);
      setModalMsg({ variant: "ok", text: `Status updated to ${updated.status}.` });
      await cases.reload();
    } catch (err) {
      setModalMsg({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to update case.",
      });
    } finally {
      setModalBusy(false);
    }
  };

  const handleShare = async () => {
    if (!selected) return;
    setModalBusy(true);
    setModalMsg(null);
    try {
      const ids = shareIdsRaw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const updated = await shareInvestigation(selected.case_id, ids);
      setSelected(updated);
      setShareIdsRaw(updated.shared_with.join(", "));
      setModalMsg({
        variant: "ok",
        text: `Case sharing updated (${updated.shared_with.length} officer(s)).`,
      });
      await cases.reload();
    } catch (err) {
      setModalMsg({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to share case.",
      });
    } finally {
      setModalBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {canCreate ? (
        <section className="intel-card" aria-label="Create new investigation">
          <h2 className="mb-4 text-base font-semibold text-white">Open New Lawful Investigation</h2>
          <form onSubmit={(e) => void handleCreate(e)} className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label htmlFor="case-ref" className="intel-label">
                Case Reference (FIR / Diary No.)
              </label>
              <input
                id="case-ref"
                required
                minLength={3}
                className="intel-input"
                placeholder="FIR-2026-0142"
                value={caseRef}
                onChange={(e) => setCaseRef(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="case-title" className="intel-label">
                Investigation Title
              </label>
              <input
                id="case-title"
                required
                minLength={3}
                className="intel-input"
                placeholder="Phishing Domain Inquiry"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="case-id-type" className="intel-label">
                Identifier Type
              </label>
              <select
                id="case-id-type"
                className="intel-input"
                value={identifierType}
                onChange={(e) => setIdentifierType(e.target.value as IdentifierType)}
              >
                {IDENTIFIER_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="case-id-value" className="intel-label">
                Identifier Value
              </label>
              <input
                id="case-id-value"
                required
                minLength={2}
                className="intel-input"
                placeholder="example-phish.invalid"
                value={identifierValue}
                onChange={(e) => setIdentifierValue(e.target.value)}
              />
            </div>
            <div className="md:col-span-2">
              <label htmlFor="case-purpose" className="intel-label">
                Lawful Investigation Purpose
              </label>
              <textarea
                id="case-purpose"
                rows={2}
                required
                minLength={10}
                className="intel-input"
                placeholder="Authorised inquiry pursuant to registered complaint..."
                value={lawfulPurpose}
                onChange={(e) => setLawfulPurpose(e.target.value)}
              />
            </div>
            <div className="md:col-span-2">
              <button type="submit" disabled={creating} className="intel-btn">
                {creating ? "Creating..." : "Create Investigation Case"}
              </button>
            </div>
          </form>
          {formMsg && (
            <div className="mt-4">
              <AlertBanner variant={formMsg.variant}>{formMsg.text}</AlertBanner>
            </div>
          )}
        </section>
      ) : (
        <AlertBanner variant="info">
          Your role has read-only or pending access. Case creation requires the{" "}
          <code>investigations:create</code> permission.
        </AlertBanner>
      )}

      <section className="intel-card" aria-label="Investigations list">
        <div className="mb-4 flex items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-white">Accessible Investigations</h2>
          <button type="button" className="intel-btn-ghost" onClick={() => void cases.reload()}>
            Refresh
          </button>
        </div>

        {cases.loading ? (
          <LoadingState label="Loading investigations..." />
        ) : cases.error ? (
          <ErrorState message={cases.error} onRetry={() => void cases.reload()} />
        ) : !cases.data || cases.data.length === 0 ? (
          <EmptyState
            title="No accessible cases"
            description="Cases you own, cases shared with you, or department/oversight cases permitted by your role will appear here."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-intel-border text-xs uppercase text-slate-400">
                  <th className="py-2 pr-3">Case ID</th>
                  <th className="py-2 pr-3">Ref</th>
                  <th className="py-2 pr-3">Title</th>
                  <th className="py-2 pr-3">Identifier</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Owner</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody>
                {cases.data.map((c) => (
                  <tr key={c.case_id} className="border-b border-intel-border/60">
                    <td className="py-2.5 pr-3 font-mono text-xs text-sky-300">{c.case_id}</td>
                    <td className="py-2.5 pr-3 text-slate-300">{c.case_reference}</td>
                    <td className="py-2.5 pr-3 font-medium text-white">{c.title}</td>
                    <td className="py-2.5 pr-3 text-xs text-slate-300">
                      {c.identifier_type}: {c.identifier_value}
                    </td>
                    <td className="py-2.5 pr-3">
                      <Badge tone={STATUS_TONE[c.status] ?? "neutral"}>{c.status}</Badge>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-xs text-slate-300">
                      {c.owner_officer_id}
                    </td>
                    <td className="flex flex-wrap gap-1.5 py-2.5">
                      {onOpenWorkspace && (
                        <button
                          type="button"
                          className="intel-btn"
                          onClick={() => onOpenWorkspace(c)}
                        >
                          Workspace
                        </button>
                      )}
                      <button
                        type="button"
                        className="intel-btn-ghost"
                        onClick={() => openCase(c)}
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Modal
        open={Boolean(selected)}
        title={selected ? `Case ${selected.case_id}` : "Case Details"}
        onClose={() => setSelected(null)}
      >
        {selected && (
          <div className="space-y-4 text-sm">
            <dl className="grid grid-cols-2 gap-3">
              <div>
                <dt className="text-xs uppercase text-slate-400">Reference</dt>
                <dd className="text-white">{selected.case_reference}</dd>
              </div>
              <div>
                <dt className="text-xs uppercase text-slate-400">Owner Officer ID</dt>
                <dd className="font-mono text-sky-300">{selected.owner_officer_id}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-xs uppercase text-slate-400">Title</dt>
                <dd className="font-medium text-white">{selected.title}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-xs uppercase text-slate-400">Identifier</dt>
                <dd className="text-slate-200">
                  {selected.identifier_type}: {selected.identifier_value}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-xs uppercase text-slate-400">Lawful Purpose</dt>
                <dd className="text-slate-300">{selected.lawful_purpose}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-xs uppercase text-slate-400">Shared With (User IDs)</dt>
                <dd className="font-mono text-xs text-slate-300">
                  {selected.shared_with.length > 0 ? selected.shared_with.join(", ") : "None"}
                </dd>
              </div>
            </dl>

            {canModifySelected && (
              <div className="space-y-3 border-t border-intel-border pt-3">
                <div className="flex flex-wrap items-end gap-2">
                  <div className="flex-1">
                    <label htmlFor="modal-status" className="intel-label">
                      Update Case Status
                    </label>
                    <select
                      id="modal-status"
                      className="intel-input"
                      value={editStatus}
                      onChange={(e) => setEditStatus(e.target.value as CaseStatus)}
                    >
                      <option value="open">Open</option>
                      <option value="in_progress">In Progress</option>
                      <option value="closed">Closed</option>
                      <option value="archived">Archived</option>
                    </select>
                  </div>
                  <button
                    type="button"
                    disabled={modalBusy}
                    className="intel-btn"
                    onClick={() => void handleUpdateStatus()}
                  >
                    Save Status
                  </button>
                </div>

                <div className="flex flex-wrap items-end gap-2">
                  <div className="flex-1">
                    <label htmlFor="modal-share" className="intel-label">
                      Share With Officer User IDs (comma-separated)
                    </label>
                    <input
                      id="modal-share"
                      type="text"
                      className="intel-input"
                      placeholder="uuid-1, uuid-2"
                      value={shareIdsRaw}
                      onChange={(e) => setShareIdsRaw(e.target.value)}
                    />
                  </div>
                  <button
                    type="button"
                    disabled={modalBusy}
                    className="intel-btn-ghost"
                    onClick={() => void handleShare()}
                  >
                    Update Sharing
                  </button>
                </div>
              </div>
            )}

            {modalMsg && <AlertBanner variant={modalMsg.variant}>{modalMsg.text}</AlertBanner>}
          </div>
        )}
      </Modal>
    </div>
  );
}
