import { useState, type FormEvent } from "react";
import { useAuth } from "../auth/AuthContext";
import { AlertBanner } from "../components/AlertBanner";

export function RotatePasswordPage() {
  const { rotatePassword, signOut, officer } = useAuth();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (newPassword !== confirmPassword) {
      setError("New password and confirmation do not match.");
      return;
    }
    setBusy(true);
    try {
      await rotatePassword(currentPassword, newPassword);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Password rotation failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-intel-bg p-6">
      <div className="w-full max-w-md intel-card border-red-500/40">
        <h1 className="text-lg font-bold text-red-300">Mandatory Password Rotation</h1>
        <p className="mt-1 text-sm text-slate-400">
          Signed in as <strong className="text-slate-200">{officer?.email}</strong>. You must rotate
          your bootstrap password before accessing investigations or admin controls.
        </p>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-3">
          <div>
            <label htmlFor="rot-current" className="intel-label">
              Current Password
            </label>
            <input
              id="rot-current"
              type="password"
              required
              autoComplete="current-password"
              className="intel-input"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="rot-new" className="intel-label">
              New Password (min 12 chars)
            </label>
            <input
              id="rot-new"
              type="password"
              required
              minLength={12}
              autoComplete="new-password"
              className="intel-input"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="rot-confirm" className="intel-label">
              Confirm New Password
            </label>
            <input
              id="rot-confirm"
              type="password"
              required
              minLength={12}
              autoComplete="new-password"
              className="intel-input"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
            />
          </div>
          {error && <AlertBanner variant="danger">{error}</AlertBanner>}
          <div className="flex gap-2 pt-2">
            <button type="submit" disabled={busy} className="intel-btn-danger flex-1">
              {busy ? "Rotating..." : "Rotate Password"}
            </button>
            <button type="button" className="intel-btn-ghost" onClick={() => void signOut()}>
              Sign Out
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
