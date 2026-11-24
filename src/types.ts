// ==========================================
// 1. ÁTOMOS Y PRIMITIVAS BASE (Single Source of Truth)
// ==========================================

import type { VulnerabilityRecord } from "../helpers/cveService";

export type ScanHostAttempt = {
  method: string;
  header: string | null;
  status: number;
  size: number;
  timestamp: Date;
};
export type AnalysisPhase = 2 | 3;
export type AnalysisState = "partial" | "complete" | "failed";
export type AnalysisConfidence = "low" | "medium" | "high";

export interface Technology {
  name: string;
  version: string | null;
}

export interface BypassAttempt {
  method: string;
  header: string | null;
  status: number;
  size: number;
  size_complete?: boolean;
  error?: string;
  timestamp: string;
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

export interface ResolvedDomain {
  host: string;
  ip: string;
}

export interface WebMetadata {
  url: string;
  status_code: number;
  title: string | null;
  webserver: string | null;
  cdn: number | null;
}

export interface SearchSploitResult {
  Title: string;
  Path: string;
}

export interface SearchSploitOutput {
  Results: SearchSploitResult[];
}

// ==========================================
// 2. BLOQUES DE INTELIGENCIA E INFRAESTRUCTURA
// ==========================================

export interface Inteligence {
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

export interface DnsPhase extends WebMetadata, ASNIntel, ResolvedDomain {}

export interface Classifier extends DnsPhase {
  priority: number;
  infra_type: number;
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
  app_status: 0 | 1;

  whois: WhoisIntel;
  whois_raw: string | null;
}

// FrontendAnalyzedTarget ahora extiende directamente de AnalyzedTarget sin repetir código
export type FrontendAnalyzedTarget = AnalyzedTarget;

// SavedAnalyzedTarget hereda y extiende manteniendo el contrato estricto con la persistencia
export interface SavedAnalyzedTarget
  extends SecurityHeaders, Omit<AnalyzedTarget, "scanId" | "id"> {
  id: number;
  scanId: number;
  target: string;
  ip: string;
  http_stack_raw: string;
  open_ports_raw: string;
  createdAt: string;
  totalHosts: number;
  previousAssetsCount?: number;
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
  hosts: Partial<FrontendAnalyzedTarget>[] | FrontendAnalyzedTarget[];
}

// ==========================================
// 4. EVENTOS Y WEBHOOKS (Acoplados al AnalyzedTarget)
// ==========================================

export interface EventPhaseEnd {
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

export interface EventPublisher {
  publish(event: string, status: string, payload: EventPhaseEnd | EventSubdomainAnalisys): void;
}

export interface RadarWebhookRequest {
  event: string;
  status: "process" | "processing" | "success" | "completed" | "failed" | "partial";
  payload: EventSubdomainAnalisys | EventPhaseEnd;
}

// ==========================================
// 5. DOMINIO DE TENANTS, USUARIOS Y AUTH
// ==========================================

export enum ChangeType {
  ADDED = 1,
  REMOVED = 2,
  MUTATION = 3,
}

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
  created_at: string;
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

export interface InvitationRow {
  id: number;
  tenant_id: number;
  organization_id: number;
  email: string;
  token: string;
  role: "viewer" | "internal_owner" | "external_auditor" | string;
  invited_by: number | null;
  status: "PENDING" | "ACCEPTED" | "EXPIRED" | string;
  accepted: number;
  accepted_by: number | null;
  expires_at: string | null;
  created_at: string;
}

export type AuthContext = {
  userId: number;
  tenantId: number;
  role: UserRole;
  planTier: PlanTier;
  userStatus: UserStatus;
  tenant_type: TenantType;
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

export interface RadarReport {
  scanId: number | bigint;
  createdAt: string;
  totalHosts: number;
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

export interface LandingStatsDTO {
  globalMetrics: {
    totalScansExecuted: number;
    totalDomainsAnalyzed: number;
    totalIpsMapped: number;
  };
  securityPosture: {
    missingSecurityHeadersPercentage: number;
    exposedDatabasesPercentage: number;
    unencryptedServicesPercentage: number;
    proxyOrCloudHostedPercentage: number;
  };
  geoDistribution: Array<{
    country: string;
    totalIps: number;
    proxyCount: number;
  }>;
  topExposedPorts: Array<{
    port: number;
    service: string;
    count: number;
  }>;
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

export interface HostDetailTarget extends SecurityHeaders {
  id: number;
  host: string;
  ip: string;
  title: string;
  statusCode: number;
  webserver: string;
  appStatus: number;
  priority: number;
  cdn: number;
  analysis_phase: AnalysisPhase;
  analysis_state: AnalysisState;
  analysis_confidence: AnalysisConfidence;
  evidence?: AnalysisEvidence;
  whois_raw: string | null;
  rootDomain: string;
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

export interface HostDetailChange {
  changeType: number;
  fieldChanged: string | null;
  oldValue: string | null;
  newValue: string | null;
  createdAt: string;
}

export interface SharedInfraRelation {
  host: string;
  relation: "same_ip";
  dataSource: "ip_proximity";
}

/**
 * Contrato centralizado para el detalle completo de un host.
 */
export interface HostDetailResponse {
  target: HostDetailTarget;
  ports: OpenPort[];
  httpStack: Technology[]; // Reutilizado de tu base central
  infra: HostDetailInfans | null;
  whois: WhoisIntel | null;
  whois_raw: string | null;
  recentChanges: HostDetailChange[];
  sharedInfra: SharedInfraRelation[];
  proximityNotice: string;
}
