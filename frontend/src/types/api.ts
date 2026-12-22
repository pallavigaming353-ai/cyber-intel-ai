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
  database_ok?: boolean;
}

export interface ProviderHealthItem {
  provider_name: string;
  category: string;
  display_name: string;
  supported_types: string[];
  source_type: string;
  configured: boolean;
  available: boolean;
  requires_api_key: string[];
  license: string;
  status: "ready" | "not_configured" | "tool_missing" | string;
  detail: string;
  version: string;
  limitations: string;
  official_docs: string;
}

export interface CLIToolHealthItem {
  tool_id: string;
  binary: string;
  installed: boolean;
  version: string;
  license: string;
  maintainer_status: string;
  docs_url: string;
}

export interface ProviderExecutionRecord {
  id: string;
  provider_name: string;
  category: string;
  source_type: string;
  status: string;
  error_class: string;
  error_message: string | null;
  attempt_count: number;
  duration_ms: number;
  observation_count: number;
  started_at: string;
  completed_at: string | null;
}

export interface OSINTObservationRecord {
  id: string;
  run_id: string;
  case_id: string;
  provider_name: string;
  category: string;
  source_name: string;
  source_url: string;
  source_type: string;
  data_status: string;
  observation_type: string;
  entity_type: string;
  entity_value: string;
  summary: string;
  raw_payload: Record<string, unknown>;
  normalized: Record<string, unknown>;
  confidence: "high" | "medium" | "low" | "informational" | string;
  confidence_rationale: string;
  verification_status: "unverified" | "verified" | "rejected" | string;
  freshness_status: string;
  limitations: string;
  evidence_sha256: string;
  retrieved_at: string;
}

export interface OSINTRunDetail {
  run_id: string;
  case_id: string;
  requested_by_officer_id: string;
  identifier_type: IdentifierType;
  identifier_value: string;
  lawful_purpose: string;
  providers_requested: string[];
  use_mock: boolean;
  status: string;
  cancel_requested: boolean;
  started_at: string;
  completed_at: string | null;
  summary: Record<string, number>;
  provider_executions: ProviderExecutionRecord[];
  observations: OSINTObservationRecord[];
}

export interface EvidenceArtifactRecord {
  evidence_id: string;
  case_id: string;
  run_id: string | null;
  observation_id: string | null;
  artifact_name: string;
  artifact_type: string;
  content_type: string;
  byte_size: number;
  sha256_hash: string;
  source_name: string;
  source_url: string;
  acquisition_method: string;
  collected_by_officer_id: string;
  is_duplicate: boolean;
  duplicate_of_evidence_id: string | null;
  metadata: Record<string, unknown>;
  acquired_at: string;
}

export interface GraphNode {
  id: string;
  entity_type: string;
  canonical_value: string;
  label: string;
  observation_count: number;
  source_providers: string[];
  first_seen_at: string;
  last_seen_at: string;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation_type: string;
  match_strength: "confirmed_exact" | "corroborated" | "possible_lead" | string;
  confidence_rationale: string;
  explanation: string;
  supporting_providers: string[];
  supporting_observation_ids: string[];
  limitations: string;
  first_observed_at: string;
}

export interface CaseGraphResponse {
  case_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  disclaimer: string;
}

export interface TimelineEventRecord {
  id: string;
  case_id: string;
  run_id: string | null;
  observation_id: string | null;
  event_time: string;
  event_type: string;
  source_name: string;
  summary: string;
  confidence: string;
  metadata: Record<string, unknown>;
}

