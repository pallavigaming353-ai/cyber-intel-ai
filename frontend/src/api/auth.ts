import type {
  AuthTokenResponse,
  HealthResponse,
  OfficerProfile,
  RegisterRequest,
} from "../types/api";
import { apiRequest } from "./client";

export async function getHealth(): Promise<HealthResponse> {
  return apiRequest<HealthResponse>("/health", { skipUnauthorizedHook: true });
}

export async function fetchCsrfToken(): Promise<{ csrf_token: string }> {
  return apiRequest<{ csrf_token: string }>("/auth/csrf", { skipUnauthorizedHook: true });
}

export async function login(email: string, password: string): Promise<AuthTokenResponse> {
  return apiRequest<AuthTokenResponse>("/auth/login", {
    method: "POST",
    body: { email, password },
    skipUnauthorizedHook: true,
  });
}

export async function registerOfficer(payload: RegisterRequest): Promise<OfficerProfile> {
  return apiRequest<OfficerProfile>("/auth/register", {
    method: "POST",
    body: payload,
    skipUnauthorizedHook: true,
  });
}

export async function getMe(): Promise<OfficerProfile> {
  return apiRequest<OfficerProfile>("/auth/me", { skipUnauthorizedHook: true });
}

export async function rotatePassword(
  currentPassword: string,
  newPassword: string,
): Promise<AuthTokenResponse> {
  return apiRequest<AuthTokenResponse>("/auth/rotate-password", {
    method: "POST",
    body: { current_password: currentPassword, new_password: newPassword },
    skipUnauthorizedHook: true,
  });
}

export async function logout(): Promise<void> {
  await apiRequest<{ status: string }>("/auth/logout", {
    method: "POST",
    skipUnauthorizedHook: true,
  });
}
