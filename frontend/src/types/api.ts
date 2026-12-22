export type Role =
  | "super_admin"
  | "admin"
  | "senior_officer"
  | "investigating_officer"
  | "auditor";

export type AccountStatus = "pending" | "approved" | "rejected" | "suspended";
export type ApprovalStatus = "pending" | "approved" | "rejected";
export type CaseStatus = "open" | "in_progress" | "closed" | "archived";
export type IdentifierType =
  | "phone"
  | "email"
  | "username"
  | "social_url"
  | "domain"
  | "ip_address"
  | "other";

export interface OfficerProfile {
  id: string;
  officer_id: string | null;
  full_name: string;
  email: string;
  phone: string | null;
  phone_verified: boolean;
  auth_provider: "local" | "google" | "supabase";
  role: Role;
  department: string;
  designation: string;
  jurisdiction: string;
  permissions: string[];
  account_status: AccountStatus;
  approval_status: ApprovalStatus;
  approved_by: string | null;
  approved_at: string | null;
  rejection_reason: string | null;
  must_rotate_password: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface AuthTokenResponse {
  access_token: string;
  token_type: "bearer";
  expires_in_seconds: number;
  officer: OfficerProfile;
}

export interface RegisterRequest {
  full_name: string;
  email: string;
  password: string;
  phone?: string;
  department: string;
  designation: string;
  jurisdiction: string;
}

export interface InvestigationRecord {
  id: string;
  case_id: string;
  case_reference: string;
  title: string;
  lawful_purpose: string;
  identifier_type: IdentifierType;
  identifier_value: string;
  status: CaseStatus;
  owner_user_id: string;
  owner_officer_id: string;
  shared_with: string[];
  created_at: string;
}

export interface CreateInvestigationRequest {
  case_reference: string;
  title: string;
  lawful_purpose: string;
  identifier_type: IdentifierType;
  identifier_value: string;
}

export interface UpdateInvestigationRequest {
  title?: string;
  lawful_purpose?: string;
  status?: CaseStatus;
}

export interface AuditLogEntry {
  seq: number;
  event_id: string;
  timestamp: string;
  actor_user_id: string | null;
  actor_officer_id: string | null;
  actor_role: string | null;
  action: string;
  severity: "info" | "warning" | "security_alert";
  target_type: string | null;
  target_id: string | null;
  ip_address: string | null;
  prev_hash: string;
  entry_hash: string;
  details: Record<string, unknown>;
}

export interface AdminOverviewResponse {
  total_officers: number;
  approved_officers: number;
  pending_approvals: number;
  suspended_accounts: number;
  rejected_accounts: number;
  total_investigations: number;
  active_sessions: number;
  security_alerts: number;
  recent_activity: Array<{
    seq: number;
    event_id: string;
    timestamp: string;
    actor_officer_id: string | null;
    actor_role: string | null;
    action: string;
    severity: "info" | "warning" | "security_alert";
    target_type: string | null;
    target_id: string | null;
  }>;
}

export interface AuditVerifyResponse {
  valid: boolean;
  total_entries: number;
  broken_at_seq: number | null;
  detail: string;
  details?: {
    head_hash?: string;
    seq_gaps_detected?: number[];
    head_hmac?: string;
  } | null;
}

export interface HealthResponse {
  status: string;
  service: string;
  phase: string;
  database_dialect?: string;
}
