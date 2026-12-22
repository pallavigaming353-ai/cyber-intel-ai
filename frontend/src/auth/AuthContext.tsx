import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import * as authApi from "../api/auth";
import { setUnauthorizedHandler } from "../api/client";
import type { OfficerProfile, RegisterRequest } from "../types/api";

interface AuthContextValue {
  officer: OfficerProfile | null;
  loading: boolean;
  hasPermission: (permission: string) => boolean;
  signIn: (email: string, password: string) => Promise<void>;
  register: (payload: RegisterRequest) => Promise<OfficerProfile>;
  rotatePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  signOut: () => Promise<void>;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [officer, setOfficer] = useState<OfficerProfile | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  const refreshSession = useCallback(async () => {
    try {
      const me = await authApi.getMe();
      setOfficer(me);
    } catch {
      setOfficer(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setOfficer(null);
    });
    void refreshSession();
    return () => {
      setUnauthorizedHandler(null);
    };
  }, [refreshSession]);

  const signIn = useCallback(async (email: string, password: string) => {
    const res = await authApi.login(email, password);
    setOfficer(res.officer);
  }, []);

  const register = useCallback(async (payload: RegisterRequest) => {
    return authApi.registerOfficer(payload);
  }, []);

  const rotatePassword = useCallback(async (currentPassword: string, newPassword: string) => {
    const res = await authApi.rotatePassword(currentPassword, newPassword);
    setOfficer(res.officer);
  }, []);

  const signOut = useCallback(async () => {
    try {
      await authApi.logout();
    } finally {
      setOfficer(null);
    }
  }, []);

  const hasPermission = useCallback(
    (permission: string) => Boolean(officer?.permissions.includes(permission)),
    [officer],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      officer,
      loading,
      hasPermission,
      signIn,
      register,
      rotatePassword,
      signOut,
      refreshSession,
    }),
    [officer, loading, hasPermission, signIn, register, rotatePassword, signOut, refreshSession],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside <AuthProvider>");
  }
  return ctx;
}
