// ==========================================
// 1. ÁTOMOS Y PRIMITIVAS BASE (Single Source of Truth)
// ==========================================

import type { VulnerabilityRecord } from "../helpers/cveService";
import type { CDN_PROVIDERS } from "./const";

export enum ChangeType {
  ADDED = 1,
  REMOVED = 2,
  MUTATION = 3,
}
export type INFRA_TYPE = 0 | 1 | 2;
export type AnalysisPhase = 2 | 3;
export type AnalysisState = "partial" | "complete" | "failed";
export type AnalysisConfidence = "low" | "medium" | "high";

export interface Technology {
  name: string;
  version: string | null;
}
export type ScanHostAttempt = {
  method: string;
  header: string | null;
  status: number;
  size: number;
  timestamp: Date;
};
export interface BypassAttempt {
  method: string;
  header: string | null;
  status: number;
  size: number;
  size_complete?: boolean;
  error?: string;
  timestamp: Date;
}

export interface BypassAttempRow {
  ordinal: number | null;
  kind: string | null;
  method: string | null;
  requestHeader: string | null;
  statusCode: number | null;
  sizeBytes: number | null;
  sizeComplete: boolean | null;
  error: string | null;
  attemptedAt: string | null;
}
export interface OpenPort {
  port: number;
  service: string | null;
  protocol: number;
  version: string | null;
  transport: number;
}

export interface WhoisIntel {
  registrar: string | null;
  creationDate: string | null;
  expirationDate: string | null;
  nameServers: string[];
  status?: string[];
  emails: string | null | string[];
  raw: string;
}

// Único punto de verdad para los headers de seguridad
export interface SecurityHeaders {
  hsts: boolean | null;
  csp: boolean | null;
  xfo: boolean | null;
  nosniff: boolean | null;
}

export interface AnalysisEvidence {
  dns: boolean;
  asn: boolean;
  http: boolean;
  whois: boolean;
  nmap: boolean;
  whatweb: boolean;
}

interface ResolvedDomain {
  host: string;
  ip: string;
}

interface WebMetadata {
  url: string;
  status_code: number;
  title: string | null;
  webserver: string | null;
  cdn: CDN_PROVIDERS | null;
}

// ==========================================
// 2. BLOQUES DE INTELIGENCIA E INFRAESTRUCTURA
// ==========================================

interface Inteligence {
  country: string | null;
  query: string | null;
  hosting: boolean | null;
  proxy: boolean | null;
  reverse: string | null;
  asname: string | null;
  as: string | null;
  org: string | null;
  regionName: string | null;
  status: string | null;
  message: string | null;
  isProxy: boolean | null;
  isCloud: boolean | null;
}

export interface ASNIntel extends Inteligence {
  asn: string | null;
  asn_owner: string | null;
}
export interface Fingerprint {
  product: string | null;
  version: string | null;
  server: string | null;
}

export interface HttpIntel {
  protocol: number | null;
  status: number;
  security: SecurityHeaders;
  server: string | null;
  poweredBy: string | null;
  cookies: boolean | null;
  attempts: BypassAttempt[];
  headers?: Record<string, string>;
  error?: string | null;
}

// ==========================================
// 3. MODELO CENTRAL DE OBJETIVOS (AnalyzedTarget y derivados)
// ==========================================

interface DnsPhase extends WebMetadata, ASNIntel, ResolvedDomain {}

interface Classifier extends DnsPhase {
  priority: number;
  infra_type: INFRA_TYPE;
  action: number;
}

/**
 * ORIGEN CENTRAL DE VERDAD PARA UN TARGET.
 * Cualquier cambio en fases, análisis o estructura se refleja automáticamente aquí.
 */
export interface AnalyzedTarget extends Classifier {
  scanId: number | bigint;
  id: number | bigint;
  analysis_phase?: AnalysisPhase;
  analysis_state?: AnalysisState;
  analysis_confidence?: AnalysisConfidence;
  evidence?: AnalysisEvidence;

  // Fases avanzadas e Inteligencia técnica
  http_intel: HttpIntel;
  http_stack: Technology[];
  open_ports: OpenPort[];
  vulnerabilities: VulnerabilityRecord[];
  infra_status: number | null;
  // is the app alive?
  app_status: 0 | 1;

  whois: WhoisIntel;
  whois_raw: string | null;
}

// FrontendAnalyzedTarget ahora extiende directamente de AnalyzedTarget sin repetir código
export type FrontendAnalyzedTarget = AnalyzedTarget;

// SavedAnalyzedTarget hereda y extiende manteniendo el contrato estricto con la persistencia

// ==========================================
// 4. EVENTOS Y WEBHOOKS (Acoplados al AnalyzedTarget)
// ==========================================

interface EventPhaseEnd {
  scanId: number | bigint;
  status: "completed";
  total_stages_executed: number;
  total_subdomains_found: number;
  analysis_phase?: AnalysisPhase;
  analysis_state?: AnalysisState;
  analysis_confidence?: AnalysisConfidence;
}

export interface EventSubdomainAnalisys extends AnalyzedTarget {
  total_stages_executed?: number;
}

export interface RadarWebhookRequest {
  event: string;
  status: "process" | "processing" | "success" | "completed" | "failed" | "partial";
  timestamp?: string;
  payload: EventSubdomainAnalisys | EventPhaseEnd;
}

// ==========================================
// 5. DOMINIO DE TENANTS, USUARIOS Y AUTH
// ==========================================

export type TenantType = "company_internal" | "mssp_auditor";
export type GrantedRole = "internal_owner" | "external_auditor" | "viewer" | "banned";
export type PlanTier = "free" | "premium";
export type UserStatus = "active" | "unverified" | "suspended";
export type UserRole = "user" | "platform_admin" | "support";

export interface TenantRow {
  id: number;
  name: string;
  plan_tier: PlanTier;
  stripe_customer_id: string | null;
  tenant_type: TenantType;
  created_at: Date;
}

export interface UserRow {
  id: number;
  tenant_id: number;
  email: string;
  password_hash: string;
  role: UserRole;
  status: UserStatus;
  tenant_type: TenantType;
}

export interface UserSessionPayload {
  userId: number;
  email: string;
  userRole: string;
  userStatus: UserStatus;
  tenantId: number;
  tenantName: string;
  tenantType: TenantType;
  planTier: PlanTier;
  associatedDomains: Array<{
    organization_id: number;
    organization_name: string;
    root_domain: string;
    verified: number;
    granted_role: GrantedRole;
  }>;
}

export interface OrganizationRow {
  id: number;
  name: string;
  rootDomain: string;
  verification_token: string | null;
  verified: number;
}
export interface OrganizationMemberRole {
  grantedRole: GrantedRole;
  orgDomain: string;
  organizationId: number;
}
export type InvitationRole = "viewer" | "internal_owner" | "external_auditor";
export type InvitationStatus = "PENDING" | "ACCEPTED" | "EXPIRED";
export interface InvitationRow {
  id: number;
  tenant_id: number;
  organization_id: number;
  email: string;
  token: string;
  role: InvitationRole;
  invited_by: number | null;
  status: InvitationStatus;
  accepted: number;
  accepted_by: number | null;
  expires_at: string | null;
  created_at: string;
}
export interface UserOrganizationMembership {
  organization_id: number;
  root_domain: string;
  verified: number;
  granted_role: string;
}

export type AuthContext = {
  userId: number;
  tenantId: number;
  role: UserRole;
  planTier: PlanTier;
  userStatus: UserStatus;
  tenant_type: TenantType;
  /** True for public guest (demo) sessions. The router rejects every route not marked read-only safe. */
  readOnly?: boolean;
};

export type OrgAuthContext = AuthContext & {
  orgId: number;
  orgRole: GrantedRole;
  orgDomain: string;
};

export type RequireOrgRoleResult =
  | { errorResponse: Response; newContext?: never }
  | { newContext: OrgAuthContext; errorResponse?: never };

export interface MemberDTO {
  userId: number;
  email: string;
  grantedRole: GrantedRole;
  joinedAt: string;
  invitedByEmail: string | null;
}

// ==========================================
// 6. REPORTES Y UTILIDADES EXTERNAS
// ==========================================

export interface ScanSummary {
  globalRiskScore: "HIGH" | "SAFE";
  totalAssets: number;
  criticalHosts: number;
  totalVulnerabilities: number;
  verifiedServers: number;
}

export interface RadarReport {
  scanId: number | bigint;
  createdAt: string;
  totalHosts: number;
  summary: ScanSummary | null;
  previousAssetsCount?: number;
  hosts: Partial<FrontendAnalyzedTarget>[] | FrontendAnalyzedTarget[];
  filters: {
    httpStatus: number[];
    Ports: number[];
    ASN: string[];
    webTechStack: string[];
  };
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
    hasNext: boolean;
    hasPrevious: boolean;
  };
}

export interface ValidateOwnershipParams {
  domain: string;
  tenantId: number;
  userId: number;
  method: "dns" | "http";
  demoBypass?: boolean;
}

interface DnsAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

export interface CloudflareDnsResponse {
  Status: number;
  TC: boolean;
  RD: boolean;
  RA: boolean;
  AD: boolean;
  CD: boolean;
  Question?: Array<{ name: string; type: number }>;
  Answer?: DnsAnswer[];
}

export interface RadarEventPayload {
  tenantId?: number;
  userId?: number;
  [key: string]: unknown;
}

export interface HostDetailInfans {
  asn: string;
  asnOwner: string;
  org: string;
  country: string;
  asname: string;
  region: string;
  hosting: boolean | null;
  isCloud: boolean | null;
  isProxy: boolean | null;
  reverse: string;
  lastUpdated: string;
  scope?: "ip";
}
