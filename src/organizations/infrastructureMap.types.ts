import { z } from "zod";

export const InfrastructureMapQuerySchema = z.object({
  country: z.string().trim().min(1).max(120).optional(),
  asn: z.string().trim().min(1).max(32).optional(),
  server: z.string().trim().min(1).max(200).optional(),
}).strict();

export type InfrastructureMapQuery = z.infer<typeof InfrastructureMapQuerySchema> & {
  organizationId: number;
  tenantId: number;
};

export interface InfrastructureMapResponse {
  success: true;
  organizationId: number;
  scanId: number | null;
  generatedAt: string;
  summary: {
    totalHosts: number;
    totalIPs: number;
    totalCountries: number;
    totalRegions: number;
    totalASNs: number;
    totalProviders: number;
    totalServers: number;
    enrichedIPs: number;
    nonCloudIPs: number;
    cloudIPs: number;
    hostingIPs: number;
    proxyIPs: number;
    directIPs: number;
    unknownClassificationIPs: number;
  };
  countries: Array<{
    country: string;
    totalIPs: number;
    totalHosts: number;
    totalASNs: number;
    totalProviders: number;
    totalServers: number;
    cloudIPs: number;
    hostingIPs: number;
    proxyIPs: number;
    directIPs: number;
    unknownClassificationIPs: number;
    hostsWithFindings: number;
  }>;
  regions: Array<{
    country: string;
    region: string;
    totalIPs: number;
    totalHosts: number;
    asns: Array<{
      asn: string;
      asnOwner: string | null;
      asname: string | null;
      totalIPs: number;
    }>;
  }>;
  asns: Array<{
    asn: string;
    asnOwner: string | null;
    asname: string | null;
    totalIPs: number;
    totalHosts: number;
    countries: number;
    providers: string[];
    cloudIPs: number;
    hostingIPs: number;
    proxyIPs: number;
  }>;
  servers: Array<{
    fingerprint: string;
    totalIPs: number;
    totalHosts: number;
    countries: number;
    asns: number;
  }>;
  providers: Array<{
    provider: string;
    totalIPs: number;
    totalHosts: number;
    countries: number;
    asns: number;
  }>;
}

export type InfrastructureMapRepositoryResult = {
  scanId: number;
  summary: InfrastructureMapResponse["summary"] | null;
  countries: InfrastructureMapResponse["countries"];
  regions: InfrastructureMapResponse["regions"];
  asns: InfrastructureMapResponse["asns"];
  servers: InfrastructureMapResponse["servers"];
  providers: InfrastructureMapResponse["providers"];
};
