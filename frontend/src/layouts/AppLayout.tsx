import { useState, type ReactNode } from "react";
import { useAuth } from "../auth/AuthContext";
import { Badge } from "../components/Badge";

export type NavKey =
  | "dashboard"
  | "cases"
  | "admin-overview"
  | "admin-officers"
  | "admin-audit";

interface NavItem {
  key: NavKey;
  label: string;
  section: "Workspace" | "Administration";
  permission?: string;
}

const NAV_ITEMS: NavItem[] = [
  { key: "dashboard", label: "Dashboard", section: "Workspace" },
  { key: "cases", label: "Investigation Cases", section: "Workspace" },
  {
    key: "admin-overview",
    label: "Overview & Approvals",
    section: "Administration",
    permission: "admin:overview",
  },
  {
    key: "admin-officers",
    label: "Officer Directory",
    section: "Administration",
    permission: "admin:officers:read",
  },
  {
    key: "admin-audit",
    label: "Tamper-Evident Audit",
    section: "Administration",
    permission: "admin:audit:read",
  },
];

const PAGE_TITLES: Record<NavKey, string> = {
  dashboard: "Intelligence Workspace",
  cases: "Investigation Cases",
  "admin-overview": "Admin Overview & Approvals",
  "admin-officers": "Officer Directory & RBAC",
  "admin-audit": "Tamper-Evident Audit Logs",
};

export function AppLayout({
  active,
  onNavigate,
  children,
}: {
  active: NavKey;
  onNavigate: (key: NavKey) => void;
  children: ReactNode;
}) {
  const { officer, hasPermission, signOut } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  const workspaceItems = NAV_ITEMS.filter((i) => i.section === "Workspace");
  const adminItems =
    officer && !officer.must_rotate_password
      ? NAV_ITEMS.filter(
          (i) => i.section === "Administration" && (!i.permission || hasPermission(i.permission)),
        )
      : [];

  const handleSelect = (key: NavKey) => {
    onNavigate(key);
    setMobileOpen(false);
  };

  return (
    <div className="flex min-h-screen flex-col bg-intel-bg text-slate-200 lg:flex-row">
      {/* Mobile Header */}
      <div className="flex items-center justify-between border-b border-intel-border bg-intel-surface px-4 py-3 lg:hidden">
        <div className="flex items-center gap-2">
          <span className="h-2.5 w-2.5 rounded-full bg-intel-glow shadow-[0_0_10px_#38bdf8]" />
          <span className="text-sm font-bold tracking-widest text-white">CYBER INTEL AI</span>
        </div>
        <button
          type="button"
          className="intel-btn-ghost"
          aria-expanded={mobileOpen}
          aria-label="Toggle navigation menu"
          onClick={() => setMobileOpen((v) => !v)}
        >
          {mobileOpen ? "Close" : "Menu"}
        </button>
      </div>

      {/* Sidebar */}
      <aside
        className={`${
          mobileOpen ? "flex" : "hidden"
        } w-full shrink-0 flex-col border-b border-intel-border bg-intel-surface p-4 lg:flex lg:w-64 lg:border-b-0 lg:border-r`}
        aria-label="Primary navigation"
      >
        <div className="mb-6 hidden items-center gap-2.5 px-2 lg:flex">
          <span className="h-3 w-3 rounded-full bg-intel-glow shadow-[0_0_12px_#38bdf8]" />
          <span className="text-base font-bold tracking-widest text-white">CYBER INTEL AI</span>
        </div>

        <nav className="flex flex-1 flex-col gap-1">
          <p className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-400">
            Workspace
          </p>
          {workspaceItems.map((item) => (
            <button
              key={item.key}
              type="button"
              onClick={() => handleSelect(item.key)}
              aria-current={active === item.key ? "page" : undefined}
              className={`rounded-lg px-3 py-2 text-left text-sm font-medium transition ${
                active === item.key
                  ? "bg-intel-panel text-intel-glow"
                  : "text-slate-300 hover:bg-intel-panel hover:text-white"
              }`}
            >
              {item.label}
            </button>
          ))}

          <div className="mt-4">
            <p className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-400">
              OSINT Modules (P2)
            </p>
            <div className="flex items-center justify-between rounded-lg px-3 py-1.5 text-xs text-slate-500">
              <span>Phone / Email / User</span>
              <Badge tone="neutral">P2</Badge>
            </div>
            <div className="flex items-center justify-between rounded-lg px-3 py-1.5 text-xs text-slate-500">
              <span>Domain / IP / Web</span>
              <Badge tone="neutral">P2</Badge>
            </div>
          </div>

          {adminItems.length > 0 && (
            <div className="mt-4">
              <p className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-400">
                Admin Control Panel
              </p>
              <div className="flex flex-col gap-1">
                {adminItems.map((item) => (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => handleSelect(item.key)}
                    aria-current={active === item.key ? "page" : undefined}
                    className={`rounded-lg px-3 py-2 text-left text-sm font-medium transition ${
                      active === item.key
                        ? "bg-intel-panel text-intel-glow"
                        : "text-slate-300 hover:bg-intel-panel hover:text-white"
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            </div>
          )}
        </nav>

        <div className="mt-6 border-t border-intel-border pt-4">
          {officer && (
            <div className="mb-3 px-1">
              <p className="truncate text-sm font-semibold text-white">{officer.full_name}</p>
              <p className="truncate text-xs text-slate-400">{officer.role.replace(/_/g, " ")}</p>
            </div>
          )}
          <button
            type="button"
            className="intel-btn-ghost w-full"
            onClick={() => void signOut()}
          >
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-y-auto p-5 lg:p-8">
        <header className="mb-6 flex flex-wrap items-center justify-between gap-4 border-b border-intel-border pb-4">
          <div>
            <h1 className="text-xl font-bold text-white">{PAGE_TITLES[active]}</h1>
            <p className="text-xs text-slate-400">
              Authorised Law-Enforcement Access Only • All Actions Audit-Logged
            </p>
          </div>
          <div>
            {officer?.officer_id ? (
              <Badge tone="ok">{officer.officer_id}</Badge>
            ) : (
              <Badge tone={officer?.account_status === "rejected" ? "danger" : "warn"}>
                {officer ? officer.account_status : "unverified"}
              </Badge>
            )}
          </div>
        </header>

        {children}
      </main>
    </div>
  );
}
