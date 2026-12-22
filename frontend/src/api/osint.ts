import type {
  CaseGraphResponse,
  CLIToolHealthItem,
  EvidenceArtifactRecord,
  IdentifierType,
  OSINTObservationRecord,
  OSINTRunDetail,
  ProviderHealthItem,
  TimelineEventRecord,
} from "../types/api";
import { apiRequest } from "./client";

export async function listProviders(): Promise<{
  providers: ProviderHealthItem[];
  cli_tools: CLIToolHealthItem[];
}> {
  return apiRequest("/osint/providers");
}

export async function previewPlan(payload: {
  identifier_type: IdentifierType;
  identifier_value: string;
  providers?: string[];
  use_mock?: boolean;
}): Promise<{
  identifier_type: string;
  normalized_target: string;
  use_mock: boolean;
  providers: ProviderHealthItem[];
}> {
  return apiRequest("/osint/plan", { method: "POST", body: payload });
}

export async function startRun(
  caseId: string,
  payload: {
    identifier_type?: IdentifierType;
    identifier_value?: string;
    lawful_purpose?: string;
    providers?: string[];
    use_mock?: boolean;
  },
): Promise<OSINTRunDetail> {
  return apiRequest(`/investigations/${encodeURIComponent(caseId)}/osint/runs`, {
    method: "POST",
    body: payload,
  });
}

export async function listCaseRuns(caseId: string): Promise<OSINTRunDetail[]> {
  return apiRequest(`/investigations/${encodeURIComponent(caseId)}/osint/runs`);
}

export async function cancelRun(caseId: string, runId: string): Promise<void> {
  await apiRequest(
    `/investigations/${encodeURIComponent(caseId)}/osint/runs/${encodeURIComponent(runId)}/cancel`,
    { method: "POST" },
  );
}

export async function retryRun(caseId: string, runId: string): Promise<OSINTRunDetail> {
  return apiRequest(
    `/investigations/${encodeURIComponent(caseId)}/osint/runs/${encodeURIComponent(runId)}/retry`,
    { method: "POST" },
  );
}

export async function listObservations(caseId: string): Promise<OSINTObservationRecord[]> {
  return apiRequest(`/investigations/${encodeURIComponent(caseId)}/observations`);
}

export async function verifyObservation(
  caseId: string,
  observationId: string,
  verificationStatus: "verified" | "rejected" | "unverified",
  note: string,
): Promise<OSINTObservationRecord> {
  return apiRequest(
    `/investigations/${encodeURIComponent(caseId)}/observations/${encodeURIComponent(observationId)}/verify`,
    {
      method: "PATCH",
      body: { verification_status: verificationStatus, note },
    },
  );
}

export async function listEvidence(caseId: string): Promise<EvidenceArtifactRecord[]> {
  return apiRequest(`/investigations/${encodeURIComponent(caseId)}/evidence`);
}

export async function uploadEvidence(
  caseId: string,
  payload: {
    artifact_name: string;
    artifact_type: string;
    content_type: string;
    content_text: string;
    source_name: string;
    source_url?: string;
  },
): Promise<EvidenceArtifactRecord> {
  return apiRequest(`/investigations/${encodeURIComponent(caseId)}/evidence`, {
    method: "POST",
    body: payload,
  });
}

export async function verifyEvidence(
  caseId: string,
  evidenceId: string,
): Promise<{ evidence_id: string; sha256_hash: string; intact: boolean; byte_size: number }> {
  return apiRequest(
    `/investigations/${encodeURIComponent(caseId)}/evidence/${encodeURIComponent(evidenceId)}/verify`,
  );
}

export async function getCaseGraph(caseId: string): Promise<CaseGraphResponse> {
  return apiRequest(`/investigations/${encodeURIComponent(caseId)}/graph`);
}

export async function getCaseTimeline(
  caseId: string,
): Promise<{ case_id: string; events: TimelineEventRecord[] }> {
  return apiRequest(`/investigations/${encodeURIComponent(caseId)}/timeline`);
}

export function reportDownloadUrl(caseId: string, format: "json" | "pdf"): string {
  return `/api/v1/investigations/${encodeURIComponent(caseId)}/reports/${format}`;
}

export function evidenceDownloadUrl(caseId: string, evidenceId: string): string {
  return `/api/v1/investigations/${encodeURIComponent(caseId)}/evidence/${encodeURIComponent(evidenceId)}/download`;
}
