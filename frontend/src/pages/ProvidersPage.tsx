import { listProviders } from "../api/osint";
import { Badge } from "../components/Badge";
import { ErrorState, LoadingState } from "../components/States";
import { useAsync } from "../hooks/useAsync";

export function ProvidersPage() {
  const state = useAsync(() => listProviders(), []);

  if (state.loading) return <LoadingState label="Checking live provider & CLI tool status..." />;
  if (state.error) return <ErrorState message={state.error} onRetry={() => void state.reload()} />;
  if (!state.data) return null;

  const { providers, cli_tools } = state.data;

  return (
    <div className="space-y-6">
      <section className="intel-card">
        <div className="mb-4 flex items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-white">OSINT Providers ({providers.length})</h2>
            <p className="text-xs text-slate-400">
              Real server-side availability only. API keys are never exposed to the browser.
            </p>
          </div>
          <button type="button" className="intel-btn-ghost" onClick={() => void state.reload()}>
            Refresh Health
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-intel-border uppercase text-slate-400">
                <th className="py-2 pr-3">Provider</th>
                <th className="py-2 pr-3">Category</th>
                <th className="py-2 pr-3">Source</th>
                <th className="py-2 pr-3">Supports</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">License</th>
                <th className="py-2">Notes</th>
              </tr>
            </thead>
            <tbody>
              {providers.map((p) => (
                <tr key={p.provider_name} className="border-b border-intel-border/60">
                  <td className="py-2.5 pr-3">
                    <p className="font-semibold text-white">{p.display_name}</p>
                    <p className="font-mono text-[11px] text-slate-400">{p.provider_name}</p>
                  </td>
                  <td className="py-2.5 pr-3 uppercase text-slate-300">{p.category}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{p.source_type}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{p.supported_types.join(", ")}</td>
                  <td className="py-2.5 pr-3">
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
                  </td>
                  <td className="py-2.5 pr-3 text-slate-300">{p.license}</td>
                  <td className="py-2.5 text-slate-400">{p.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="intel-card">
        <h2 className="mb-3 text-base font-semibold text-white">Allowlisted CLI Tool Registry</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-intel-border uppercase text-slate-400">
                <th className="py-2 pr-3">Tool ID</th>
                <th className="py-2 pr-3">Binary</th>
                <th className="py-2 pr-3">Installed</th>
                <th className="py-2 pr-3">Version</th>
                <th className="py-2 pr-3">License</th>
                <th className="py-2">Maintenance</th>
              </tr>
            </thead>
            <tbody>
              {cli_tools.map((t) => (
                <tr key={t.tool_id} className="border-b border-intel-border/60">
                  <td className="py-2 pr-3 font-mono text-sky-300">{t.tool_id}</td>
                  <td className="py-2 pr-3 font-mono text-slate-300">{t.binary}</td>
                  <td className="py-2 pr-3">
                    <Badge tone={t.installed ? "ok" : "neutral"}>
                      {t.installed ? "installed" : "not installed"}
                    </Badge>
                  </td>
                  <td className="py-2 pr-3 text-slate-300">{t.version || "—"}</td>
                  <td className="py-2 pr-3 text-slate-300">{t.license}</td>
                  <td className="py-2 text-slate-400">{t.maintainer_status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
