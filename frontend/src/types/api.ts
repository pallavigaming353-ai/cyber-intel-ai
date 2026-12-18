export type Role =
  | "super_admin"
  | "admin"
  | "senior_officer"
  | "investigating_officer"
  | "auditor";

export type AccountStatus = "pending" | "approved" | "rejected" | "suspended";

export type DataStatus =
  | "found"
  | "not_found"
  | "unavailable"
  | "rate_limited"
  | "not_configured";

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
  approval_status: "pending" | "approved" | "rejected";
  approved_by: string | null;
  approved_at: string | null;
  rejection_reason: string | null;
  created_at: string;
  last_login_at: string | null;
}

export interface AuthTokenResponse {
  access_token: string;
  token_type: "bearer";
  expires_in_seconds: number;
  officer: OfficerProfile;
}

export interface InvestigationRecord {
  id: string;
  case_id: string;
  case_reference: string;
  title: string;
  lawful_purpose: string;
  identifier_type: string;
  identifier_value: string;
  status: string;
  owner_user_id: string;
  owner_officer_id: string;
  created_at: string;
}

export interface OSINTFindingRecord {
  finding_id: string;
  run_id: string;
  case_id: string;
  officer_id: string;
  module: string;
  category: string;
  source_name: string;
  source_url: string;
  collected_at: string;
  data_status: DataStatus;
  confidence: string;
  verification_status: string;
  summary: string;
  data: Record<string, unknown>;
}

export interface OSINTRunResponse {
  run_id: string;
  case_id: string;
  officer_id: string;
  identifier_value: string;
  lawful_purpose: string;
  modules_requested: string[];
  sources_consulted: string[];
  status: "completed" | "partial" | "failed";
  created_at: string;
  findings: OSINTFindingRecord[];
}
