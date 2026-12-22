import { useEffect, useState } from "react";
import { getInvestigation } from "./api/investigations";
import { AuthProvider, useAuth } from "./auth/AuthContext";
import { LoadingState } from "./components/States";
import { AppLayout, type NavKey } from "./layouts/AppLayout";
import { AdminAuditPage } from "./pages/AdminAuditPage";
import { AdminOfficersPage } from "./pages/AdminOfficersPage";
import { AdminOverviewPage } from "./pages/AdminOverviewPage";
import { AuthPage } from "./pages/AuthPage";
import { CasesPage } from "./pages/CasesPage";
import { CaseWorkspacePage } from "./pages/CaseWorkspacePage";
import { DashboardPage } from "./pages/DashboardPage";
import { ProvidersPage } from "./pages/ProvidersPage";
import { RotatePasswordPage } from "./pages/RotatePasswordPage";
import type { InvestigationRecord } from "./types/api";

const VALID_VIEWS = new Set<NavKey>([
  "dashboard",
  "cases",
  "workspace",
  "providers",
  "admin-overview",
  "admin-officers",
  "admin-audit",
]);

function readUrlState(): { view: NavKey; caseId: string | null } {
  const params = new URLSearchParams(window.location.search);
  const rawView = params.get("view") as NavKey | null;
  const caseId = params.get("case");
  if (rawView && VALID_VIEWS.has(rawView)) {
    return { view: rawView, caseId: caseId || null };
  }
  if (caseId) {
    return { view: "workspace", caseId };
  }
  return { view: "dashboard", caseId: null };
}

function writeUrlState(view: NavKey, caseId: string | null): void {
  const params = new URLSearchParams(window.location.search);
  params.set("view", view);
  if (view === "workspace" && caseId) {
    params.set("case", caseId);
  } else {
    params.delete("case");
  }
  const next = `${window.location.pathname}?${params.toString()}${window.location.hash}`;
  window.history.replaceState(null, "", next);
}

function WorkspaceRouter() {
  const { officer, loading, hasPermission } = useAuth();
  const initial = readUrlState();
  const [active, setActive] = useState<NavKey>(initial.view);
  const [activeCase, setActiveCase] = useState<InvestigationRecord | null>(null);
  const [restoringCase, setRestoringCase] = useState<boolean>(
    initial.view === "workspace" && Boolean(initial.caseId),
  );

  // Restore authorized case record from backend when refreshing a workspace URL
  useEffect(() => {
    if (!officer || officer.must_rotate_password) {
      setRestoringCase(false);
      return;
    }
    const { view, caseId } = readUrlState();
    if (view !== "workspace" || !caseId || activeCase?.case_id === caseId) {
      setRestoringCase(false);
      return;
    }
    let cancelled = false;
    setRestoringCase(true);
    getInvestigation(caseId)
      .then((rec) => {
        if (!cancelled) {
          setActiveCase(rec);
          setActive("workspace");
        }
      })
      .catch(() => {
        if (!cancelled) {
          setActiveCase(null);
          setActive("cases");
          writeUrlState("cases", null);
        }
      })
      .finally(() => {
        if (!cancelled) setRestoringCase(false);
      });
    return () => {
      cancelled = true;
    };
  }, [officer, activeCase?.case_id]);

  const navigate = (key: NavKey) => {
    setActive(key);
    writeUrlState(key, key === "workspace" ? activeCase?.case_id ?? null : null);
  };

  if (loading || (officer && restoringCase)) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-intel-bg">
        <LoadingState label={loading ? "Verifying officer session..." : "Restoring case workspace..."} />
      </div>
    );
  }

  if (!officer) {
    return <AuthPage />;
  }

  if (officer.must_rotate_password) {
    return <RotatePasswordPage />;
  }

  const openWorkspace = (record: InvestigationRecord) => {
    setActiveCase(record);
    setActive("workspace");
    writeUrlState("workspace", record.case_id);
  };

  const renderPage = () => {
    if (active === "workspace" && activeCase) {
      return (
        <CaseWorkspacePage
          record={activeCase}
          onBack={() => navigate("cases")}
        />
      );
    }
    if (active === "cases") return <CasesPage onOpenWorkspace={openWorkspace} />;
    if (active === "providers") return <ProvidersPage />;
    if (active === "admin-overview" && hasPermission("admin:overview")) {
      return <AdminOverviewPage />;
    }
    if (active === "admin-officers" && hasPermission("admin:officers:read")) {
      return <AdminOfficersPage />;
    }
    if (active === "admin-audit" && hasPermission("admin:audit:read")) {
      return <AdminAuditPage />;
    }
    return <DashboardPage />;
  };

  return (
    <AppLayout active={active} onNavigate={navigate}>
      {renderPage()}
    </AppLayout>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <WorkspaceRouter />
    </AuthProvider>
  );
}
