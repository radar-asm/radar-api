import { z } from "zod";

export const ActionablePortSchema = z.object({
  port: z.number().int().min(1).max(65535),
  protocol: z.number().int().nullable(),
  service: z.string().nullable(),
  version: z.string().nullable(),
});

export const ActionableSubdomainSchema = z.object({
  subdomainId: z.number().int().positive(),
  hostname: z.string().min(1),
  ports: z.array(ActionablePortSchema).max(10),
});

export const ActionablePortGroupSchema = z.object({
  port: z.number().int().min(1).max(65535),
  protocol: z.number().int().nullable(),
  service: z.string().nullable(),
  affectedSubdomains: z.number().int().nonnegative(),
});

export const ActionableCveSchema = z.object({
  cveId: z.string().min(1),
  severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]),
  score: z.number().min(0).max(10).nullable(),
  affectedSubdomains: z.number().int().nonnegative(),
});

export const ActionableIpDistributionSchema = z.object({
  ip: z.string().min(1),
  subdomainsTotal: z.number().int().nonnegative(),
  subdomainsWithFindings: z.number().int().nonnegative(),
  delta: z.object({
    added: z.number().int().nonnegative(),
    removed: z.number().int().nonnegative(),
  }),
});

export const ActionableChangeSchema = z.object({
  hostname: z.string().min(1),
  subdomainId: z.number().int().positive().nullable(),
  changeType: z.union([z.literal(1), z.literal(2), z.literal(3)]),
  field: z.string().nullable(),
  previousValue: z.string().nullable(),
  newValue: z.string().nullable(),
});

export const ActionableFindingsPaginationSchema = z.object({
  page: z.number().int().positive(),
  pageSize: z.number().int().positive().max(10),
  totalItems: z.number().int().nonnegative(),
  totalPages: z.number().int().nonnegative(),
  hasNext: z.boolean(),
  hasPrevious: z.boolean(),
});

export const ActionableFindingsResponseSchema = z.object({
  success: z.literal(true),
  organizationId: z.number().int().positive(),
  scanId: z.number().int().positive().nullable(),
  summary: z.object({
    exposedSubdomainsTotal: z.number().int().nonnegative(),
    exposedServicesTotal: z.number().int().nonnegative(),
    uniqueCvesTotal: z.number().int().nonnegative(),
    totalIps: z.number().int().nonnegative(),
    relevantChangesTotal: z.number().int().nonnegative(),
  }),
  exposedSubdomains: z.array(ActionableSubdomainSchema).max(10),
  exposedSubdomainsPagination: ActionableFindingsPaginationSchema,
  exposedPorts: z.array(ActionablePortGroupSchema).max(10),
  exposedPortsPagination: ActionableFindingsPaginationSchema,
  cves: z.array(ActionableCveSchema).max(3),
  ipDistribution: z.array(ActionableIpDistributionSchema).max(10),
  ipDistributionPagination: ActionableFindingsPaginationSchema,
  changes: z.array(ActionableChangeSchema).max(10),
  changesPagination: ActionableFindingsPaginationSchema,
});

export type ActionableFindingsPageQuery = {
  organizationId: number;
  tenantId: number;
  subdomainsPage: number;
  portsPage: number;
  ipsPage: number;
  changesPage: number;
  pageSize: number;
};

export type ActionableFindingsResponse = z.infer<typeof ActionableFindingsResponseSchema>;
