import { requestJSON } from "@/infrastructure/http/jsonRequest";
import { parseAuditChainVerification, parseAuditRecordPage, type AuditQueryRequest, type AuditVerifyRequest } from "../domain/audit";
import type { AuditRepository } from "./auditRepository";

function post(credential: string, body: unknown): RequestInit {
  return {
    method: "POST",
    headers: { Authorization: `Bearer ${credential}`, "Content-Type": "application/json" },
    body: JSON.stringify(body)
  };
}

export async function queryPlatformAudit(credential: string, request: AuditQueryRequest) {
  const body = await requestJSON<unknown>("/api/audit/v1/platform/records:query", post(credential, request));
  return parseAuditRecordPage(normalizeEmptyPage(body), "INSTALLATION", request.pageSize);
}

function normalizeEmptyPage(body: unknown) {
  // The service encodes a terminal uncounted empty Go slice as null.
  return body && typeof body === "object" && "records" in body && body.records === null &&
    !("nextCursor" in body) && !("omittedRecordCount" in body) ? { ...body, records: [] } : body;
}

export const httpAuditRepository: AuditRepository = {
  async query(credential: string, request: AuditQueryRequest, tenantId: string) {
    const body = await requestJSON<unknown>("/api/audit/v1/records:query", post(credential, request));
    return parseAuditRecordPage(normalizeEmptyPage(body), { authorityKind: "TENANT", tenantId }, request.pageSize);
  },
  async verify(credential: string, request: AuditVerifyRequest, tenantId: string) {
    const { fromSequence, maximumRecords } = request;
    const body = await requestJSON<unknown>("/api/audit/v1/integrity:verify", post(credential, request));
    const verification = parseAuditChainVerification(body, { authorityKind: "TENANT", tenantId });
    if (verification.fromSequence !== fromSequence || verification.recordCount > maximumRecords) {
      throw new Error("INVALID_AUDIT_CHAIN_RANGE");
    }
    return verification;
  }
};
