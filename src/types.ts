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

export interface WhatWebPluginDetails {
  version: string[] | null;
  string: string[] | null;
  module: string[] | null;
  os: string[] | null;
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
  status: string[];
  emails: string | null;
  raw: string;
}

export interface SecurityHeaders {
  hsts: boolean;
  csp: boolean;
  xfo: boolean;
  nosniff: boolean;
}

export interface HttpIntel {
  protocol: number | null;
  status: number;
  security: SecurityHeaders;
  server: string | null;
  poweredBy: string | null;
  cookies: boolean;
  attempts: BypassAttempt[];
  headers?: Record<string, string>;
  error?: string | null;
}

export type AnalysisPhase = 2 | 3;
export type AnalysisState = "partial" | "complete" | "failed";
export type AnalysisConfidence = "low" | "medium" | "high";

export interface AnalysisEvidence {
  dns: boolean;
  asn: boolean;
  http: boolean;
  whois: boolean;
  nmap: boolean;
  whatweb: boolean;
}

export interface Fingerprint {
  server: string | null;
  version: string | null;
  product: string | null;
}

export interface ASNIntel extends ASNinAnalyzedTarget, Inteligence {
  asn_owner: string | null;
}

interface ASNinAnalyzedTarget {
  asn: string | null;
  country: string | null;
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

export interface DnsPhase extends WebMetadata, ASNIntel, ResolvedDomain {}

export interface SearchSploitResult {
  Title: string;
  Path: string;
}

export interface SearchSploitOutput {
  Results: SearchSploitResult[] | [];
}

export interface Classifier extends DnsPhase {
  priority: number;
  infra_type: number;
  action: number;
}

export interface AnalyzedTarget
  extends Classifier, ASNinAnalyzedTarget, WebMetadata, ResolvedDomain {
  // Datos de Red e Infraestructura
  scanId: number | bigint;
  id: number | bigint;
  analysis_phase?: AnalysisPhase;
  analysis_state?: AnalysisState;
  analysis_confidence?: AnalysisConfidence;
  evidence?: AnalysisEvidence;
  asn_owner: string | null;

  // Datos de Fase 3 (Opcionales hasta que pase por la fase)
  http_intel: HttpIntel;
  http_stack: Technology[];
  open_ports: OpenPort[];

  // Datos de Fase 4
  vulnerabilities: SearchSploitResult[];
  infra_status: number | null;
  app_status: number;

  whois: WhoisIntel;
  whois_raw: string | null;
}

export interface ReconSource {
  name: string;
  cmd: string;
  args: string[];
}

export interface RadarReport {
  scanId: number | bigint;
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

export interface Inteligence {
  country: string | null;
  query: string | null;
  hosting: boolean;
  proxy: boolean;
  reverse: string | null;
  asname: string | null;
  as: string | null;
  org: string | null;
  regionName: string | null;
  status: string | null;
  message: string | null;
  isProxy: boolean;
  isCloud: boolean;
}

export interface ASNProviderIntel {
  org: string;
  isCloud: boolean;
  isProxy: boolean;
  asname: string;
}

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
// src/application/ports/EventPublisher.ts
export interface EventPublisher {
  publish(event: string, status: string, payload: EventPhaseEnd | EventSubdomainAnalisys): void;
}

export interface RadarWebhookRequest {
  event: string;
  status: "process" | "processing" | "success" | "completed";
  payload: EventSubdomainAnalisys | EventPhaseEnd;
}

export enum ChangeType {
  ADDED = 1,
  REMOVED = 2,
  MUTATION = 3,
}
export type TenantType = "company_internal" | "mssp_auditor";
export type GrantedRole = "internal_owner" | "external_auditor" | "viewer" | "banned";
export type PlanTier = "free" | "premium";
export type UserStatus = "active" | "unverfied" | "suspended";
export type UserRole = "user" | "platform_admin" | "support";

export interface TenantRow {
  id: number;
  name: string;
  plan_tier: PlanTier;
  stripe_customer_id: string | null;
  tenant_type: TenantType;
  created_at: string;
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
    verified: number; // SQLite maneja BOOLEAN como 0 o 1
    granted_role: GrantedRole;
  }>;
}

// Definimos una interfaz básica para tipar lo que devuelve la base de datos
export interface UserRow {
  id: number;
  tenant_id: number;
  email: string;
  password_hash: string;
  role: UserRole;
  status: UserStatus;
  tenant_type: TenantType;
}

// 1. Definimos el tipo exacto que escupe esta query concreta
export interface OrganizationRow {
  id: number;
  name: string;
  rootDomain: string; // Mapeado por el alias 'as rootDomain'
  verification_token: string | null;
  verified: number; // SQLite retorna 0 o 1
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
  accepted: number; // 0 o 1 (BOOLEAN en SQLite)
  accepted_by: number | null;
  expires_at: string | null;
  created_at: string;
}

export type AuthContext = {
  userId: number;
  tenantId: number;
  role: UserRole;
  planTier: "free" | "premium";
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

export interface SavedAnalyzedTarget {
  id: number;
  scanId: number;
  target: string;
  ip: string;
  priority: number;
  status: string;
  asn: string | null;
  country: string | null;
  asn_owner: string | null;
  protocol: number | null;
  status_code: number;
  title: string | null;
  webserver: string | null;
  cdn: number | null;
  analysis_phase?: AnalysisPhase;
  analysis_state?: AnalysisState;
  analysis_confidence?: AnalysisConfidence;
  evidence?: AnalysisEvidence;
  http_intel: HttpIntel;
  http_stack_raw: string;
  open_ports_raw: string;
  vulnerabilities: SearchSploitResult[];
  infra_status: number | null;
  app_status: number;
  whois: WhoisIntel;
  whois_raw: string | null;
  cookies: boolean;

  hsts: boolean;
  csp: boolean;
  xfo: boolean;
  nosniff: boolean;

  createdAt: string;
  updatedAt: string;
}

export interface FrontendAnalyzedTarget
  extends Classifier, ASNinAnalyzedTarget, WebMetadata, ResolvedDomain {
  // Datos de Red e Infraestructura
  scanId: number | bigint;
  id: number | bigint;
  analysis_phase?: AnalysisPhase;
  analysis_state?: AnalysisState;
  analysis_confidence?: AnalysisConfidence;
  evidence?: AnalysisEvidence;
  asn_owner: string | null;

  // Datos de Fase 3 (Opcionales hasta que pase por la fase)
  http_intel: HttpIntel;
  http_stack: Technology[];
  open_ports: OpenPort[];

  // Datos de Fase 4
  vulnerabilities: SearchSploitResult[];
  infra_status: number | null;
  app_status: number;

  whois: WhoisIntel;
  whois_raw: string | null;
}

export interface LandingStatsDTO {
  globalMetrics: {
    totalScansExecuted: number;
    totalDomainsAnalyzed: number;
    totalIpsMapped: number;
  };
  securityPosture: {
    missingSecurityHeadersPercentage: number; // hsts, csp, xfo en 0
    exposedDatabasesPercentage: number; // puertos 3306, 5432, 27017, etc.
    unencryptedServicesPercentage: number; // HTTP, FTP, Telnet expuestos
    proxyOrCloudHostedPercentage: number; // isProxy / isCloud en 1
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

// Interfaz para la respuesta completa de Cloudflare DoH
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
