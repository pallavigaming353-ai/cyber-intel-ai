import type {
  CreateInvestigationRequest,
  InvestigationRecord,
  UpdateInvestigationRequest,
} from "../types/api";
import { apiRequest } from "./client";

export async function listInvestigations(): Promise<InvestigationRecord[]> {
  return apiRequest<InvestigationRecord[]>("/investigations");
}

export async function getInvestigation(caseId: string): Promise<InvestigationRecord> {
  return apiRequest<InvestigationRecord>(`/investigations/${encodeURIComponent(caseId)}`);
}

export async function createInvestigation(
  payload: CreateInvestigationRequest,
): Promise<InvestigationRecord> {
  return apiRequest<InvestigationRecord>("/investigations", {
    method: "POST",
    body: payload,
  });
}

export async function updateInvestigation(
  caseId: string,
  payload: UpdateInvestigationRequest,
): Promise<InvestigationRecord> {
  return apiRequest<InvestigationRecord>(`/investigations/${encodeURIComponent(caseId)}`, {
    method: "PATCH",
    body: payload,
  });
}

export async function shareInvestigation(
  caseId: string,
  officerUserIds: string[],
): Promise<InvestigationRecord> {
  return apiRequest<InvestigationRecord>(`/investigations/${encodeURIComponent(caseId)}/share`, {
    method: "POST",
    body: { officer_user_ids: officerUserIds },
  });
}
