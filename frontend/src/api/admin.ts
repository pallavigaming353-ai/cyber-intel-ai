import type {
  AccountStatus,
  AdminOverviewResponse,
  AuditLogEntry,
  AuditVerifyResponse,
  OfficerProfile,
  Role,
} from "../types/api";
import { apiRequest } from "./client";

export async function getAdminOverview(): Promise<AdminOverviewResponse> {
  return apiRequest<AdminOverviewResponse>("/admin/overview");
}

export async function listOfficers(params?: {
  search?: string;
  account_status?: AccountStatus | "";
  department?: string;
}): Promise<OfficerProfile[]> {
  return apiRequest<OfficerProfile[]>("/admin/officers", {
    query: {
      search: params?.search,
      account_status: params?.account_status,
      department: params?.department,
    },
  });
}

export async function approveOfficer(
  userId: string,
  payload: { role: Role; verification_note: string; department?: string; jurisdiction?: string },
): Promise<OfficerProfile> {
  return apiRequest<OfficerProfile>(`/admin/officers/${encodeURIComponent(userId)}/approve`, {
    method: "POST",
    body: payload,
  });
}

export async function rejectOfficer(userId: string, reason: string): Promise<OfficerProfile> {
  return apiRequest<OfficerProfile>(`/admin/officers/${encodeURIComponent(userId)}/reject`, {
    method: "POST",
    body: { reason },
  });
}

export async function updateOfficerRole(
  userId: string,
  payload: { role: Role; reason: string; department?: string; jurisdiction?: string },
): Promise<OfficerProfile> {
  return apiRequest<OfficerProfile>(`/admin/officers/${encodeURIComponent(userId)}/role`, {
    method: "PATCH",
    body: payload,
  });
}

export async function suspendOfficer(userId: string, reason: string): Promise<OfficerProfile> {
  return apiRequest<OfficerProfile>(`/admin/officers/${encodeURIComponent(userId)}/suspend`, {
    method: "POST",
    body: { reason },
  });
}

export async function reactivateOfficer(userId: string, reason: string): Promise<OfficerProfile> {
  return apiRequest<OfficerProfile>(`/admin/officers/${encodeURIComponent(userId)}/reactivate`, {
    method: "POST",
    body: { reason },
  });
}

export async function revokeOfficerSessions(
  userId: string,
): Promise<{ user_id: string; revoked_sessions: number }> {
  return apiRequest<{ user_id: string; revoked_sessions: number }>(
    `/admin/officers/${encodeURIComponent(userId)}/revoke-sessions`,
    { method: "POST" },
  );
}

export async function getAuditLogs(params?: {
  limit?: number;
  severity?: string;
  action?: string;
}): Promise<AuditLogEntry[]> {
  return apiRequest<AuditLogEntry[]>("/admin/audit-logs", {
    query: {
      limit: params?.limit ?? 50,
      severity: params?.severity,
      action: params?.action,
    },
  });
}

export async function verifyAuditChain(): Promise<AuditVerifyResponse> {
  return apiRequest<AuditVerifyResponse>("/admin/audit-logs/verify");
}
