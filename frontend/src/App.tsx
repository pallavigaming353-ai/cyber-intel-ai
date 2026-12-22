import { useState } from "react";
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

function WorkspaceRouter() {
  const { officer, loading, hasPermission } = useAuth();
  const [active, setActive] = useState<NavKey>("dashboard");
  const [activeCase, setActiveCase] = useState<InvestigationRecord | null>(null);

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-intel-bg">
        <LoadingState label="Verifying officer session..." />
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
  };

  const renderPage = () => {
    if (active === "workspace" && activeCase) {
      return (
        <CaseWorkspacePage
          record={activeCase}
          onBack={() => setActive("cases")}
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
    <AppLayout active={active} onNavigate={setActive}>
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
