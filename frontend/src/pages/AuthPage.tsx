import { useState, type FormEvent } from "react";
import { useAuth } from "../auth/AuthContext";
import { AlertBanner } from "../components/AlertBanner";

export function AuthPage() {
  const { signIn, register } = useAuth();
  const [tab, setTab] = useState<"login" | "register">("login");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ variant: "ok" | "danger"; text: string } | null>(null);

  // Login state
  const [loginEmail, setLoginEmail] = useState("");
  const [loginPassword, setLoginPassword] = useState("");

  // Register state
  const [fullName, setFullName] = useState("");
  const [regEmail, setRegEmail] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [phone, setPhone] = useState("");
  const [department, setDepartment] = useState("");
  const [designation, setDesignation] = useState("");
  const [jurisdiction, setJurisdiction] = useState("");

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setMessage(null);
    setBusy(true);
    try {
      await signIn(loginEmail.trim(), loginPassword);
    } catch (err) {
      setMessage({
        variant: "danger",
        text: err instanceof Error ? err.message : "Sign-in failed.",
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setMessage(null);
    setBusy(true);
    try {
      await register({
        full_name: fullName.trim(),
        email: regEmail.trim(),
        password: regPassword,
        phone: phone.trim() || undefined,
        department: department.trim(),
        designation: designation.trim(),
        jurisdiction: jurisdiction.trim(),
      });
      setMessage({
        variant: "ok",
        text: "Registration submitted. Your account stays pending until an Administrator verifies your credentials and issues an Officer ID.",
      });
      setRegPassword("");
      setTab("login");
      setLoginEmail(regEmail.trim());
    } catch (err) {
      setMessage({
        variant: "danger",
        text: err instanceof Error ? err.message : "Registration failed.",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(circle_at_top,#132245_0%,#080d1a_60%)] p-6">
      <div className="w-full max-w-md rounded-2xl border border-intel-border bg-intel-surface p-7 shadow-2xl shadow-black/60">
        <div className="mb-1 flex items-center gap-2.5">
          <span className="h-3 w-3 rounded-full bg-intel-glow shadow-[0_0_12px_#38bdf8]" />
          <h1 className="text-xl font-bold tracking-widest text-white">CYBER INTEL AI</h1>
        </div>
        <p className="mb-5 text-xs text-slate-400">
          One Platform. Multiple Intelligence Sources. Smarter Investigations.
        </p>

        <div className="mb-5 grid grid-cols-2 gap-2" role="tablist" aria-label="Authentication mode">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "login"}
            onClick={() => {
              setTab("login");
              setMessage(null);
            }}
            className={`rounded-lg border px-3 py-2 text-sm font-semibold transition ${
              tab === "login"
                ? "border-intel-accent bg-intel-accent text-white"
                : "border-intel-border bg-intel-panel text-slate-300 hover:text-white"
            }`}
          >
            Officer Sign In
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "register"}
            onClick={() => {
              setTab("register");
              setMessage(null);
            }}
            className={`rounded-lg border px-3 py-2 text-sm font-semibold transition ${
              tab === "register"
                ? "border-intel-accent bg-intel-accent text-white"
                : "border-intel-border bg-intel-panel text-slate-300 hover:text-white"
            }`}
          >
            Request Access
          </button>
        </div>

        {tab === "login" ? (
          <form onSubmit={(e) => void handleLogin(e)} className="space-y-3">
            <div>
              <label htmlFor="login-email" className="intel-label">
                Official Email
              </label>
              <input
                id="login-email"
                type="email"
                autoComplete="username"
                required
                className="intel-input"
                placeholder="officer@agency.gov.in"
                value={loginEmail}
                onChange={(e) => setLoginEmail(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="login-password" className="intel-label">
                Password
              </label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                required
                className="intel-input"
                placeholder="••••••••••••"
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.target.value)}
              />
            </div>
            <button type="submit" disabled={busy} className="intel-btn mt-2 w-full">
              {busy ? "Signing in..." : "Sign In"}
            </button>
            <p className="pt-2 text-center text-[11px] text-slate-500">
              Sessions use HttpOnly, SameSite=Lax cookies with CSRF protection.
            </p>
          </form>
        ) : (
          <form onSubmit={(e) => void handleRegister(e)} className="space-y-3">
            <div>
              <label htmlFor="reg-name" className="intel-label">
                Full Name
              </label>
              <input
                id="reg-name"
                type="text"
                required
                minLength={2}
                className="intel-input"
                placeholder="Inspector A. Sharma"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="reg-email" className="intel-label">
                Official Email
              </label>
              <input
                id="reg-email"
                type="email"
                required
                className="intel-input"
                placeholder="inspector@police.gov.in"
                value={regEmail}
                onChange={(e) => setRegEmail(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="reg-password" className="intel-label">
                Password (min 10 chars)
              </label>
              <input
                id="reg-password"
                type="password"
                autoComplete="new-password"
                required
                minLength={10}
                className="intel-input"
                value={regPassword}
                onChange={(e) => setRegPassword(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="reg-phone" className="intel-label">
                Phone (optional)
              </label>
              <input
                id="reg-phone"
                type="tel"
                className="intel-input"
                placeholder="+91..."
                value={phone}
                onChange={(e) => setPhone(e.target.value)}
              />
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="reg-dept" className="intel-label">
                  Department / Unit
                </label>
                <input
                  id="reg-dept"
                  type="text"
                  required
                  className="intel-input"
                  placeholder="Cyber Crime Cell"
                  value={department}
                  onChange={(e) => setDepartment(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="reg-desig" className="intel-label">
                  Designation / Rank
                </label>
                <input
                  id="reg-desig"
                  type="text"
                  required
                  className="intel-input"
                  placeholder="Inspector"
                  value={designation}
                  onChange={(e) => setDesignation(e.target.value)}
                />
              </div>
            </div>
            <div>
              <label htmlFor="reg-juris" className="intel-label">
                Assigned Jurisdiction
              </label>
              <input
                id="reg-juris"
                type="text"
                required
                className="intel-input"
                placeholder="District HQ"
                value={jurisdiction}
                onChange={(e) => setJurisdiction(e.target.value)}
              />
            </div>
            <button type="submit" disabled={busy} className="intel-btn mt-2 w-full">
              {busy ? "Submitting..." : "Submit Registration for Admin Approval"}
            </button>
          </form>
        )}

        {message && (
          <div className="mt-4">
            <AlertBanner variant={message.variant}>{message.text}</AlertBanner>
          </div>
        )}
      </div>
    </div>
  );
}
