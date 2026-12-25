import { describe, expect, test } from "bun:test";
import type { PostgresOrganizationRepository } from "../../src/organizations/repository";
import { OrganizationService } from "../../src/organizations/service";
import { InfrastructureMapQuerySchema } from "../../src/organizations/infrastructureMap.types";
import type { UserService } from "../../src/users/service";

describe("organization dashboard endpoint contracts", () => {
  test("actionable findings keeps summaries, exposed ports, CVEs and changes without IP distribution", async () => {
    const repository = {
      getActionableFindings: async () => ({
        scanId: 8,
        summary: {
          exposedSubdomainsTotal: 61,
          exposedServicesTotal: 6,
          uniqueCvesTotal: 195,
          totalIps: 255,
          relevantChangesTotal: 7,
        },
        exposedPorts: [{ port: 22, protocol: 3, service: "ssh", affectedSubdomains: 23 }],
        exposedPortsTotal: 1,
        cves: [{ cveId: "CVE-2024-0001", severity: "HIGH" as const, score: 8.1, affectedSubdomains: 2 }],
        changes: [{
          hostname: "admin.example.com",
          subdomainId: 12,
          changeType: 3 as const,
          field: "webserver",
          previousValue: "nginx",
          newValue: "Apache",
        }],
        changesTotal: 1,
      }),
    };
    const service = new OrganizationService(
      repository as unknown as PostgresOrganizationRepository,
      {} as UserService,
    );

    const result = await service.getActionableFindings({
      organizationId: 5,
      tenantId: 2,
      portsPage: 1,
      changesPage: 1,
      pageSize: 10,
    });

    expect(result).toEqual({
      success: true,
      organizationId: 5,
      scanId: 8,
      summary: {
        exposedSubdomainsTotal: 61,
        exposedServicesTotal: 6,
        uniqueCvesTotal: 195,
        totalIps: 255,
        relevantChangesTotal: 7,
      },
      exposedPorts: [{ port: 22, protocol: 3, service: "ssh", affectedSubdomains: 23 }],
      exposedPortsPagination: {
        page: 1,
        pageSize: 10,
        totalItems: 1,
        totalPages: 1,
        hasNext: false,
        hasPrevious: false,
      },
      cves: [{ cveId: "CVE-2024-0001", severity: "HIGH", score: 8.1, affectedSubdomains: 2 }],
      changes: [{
        hostname: "admin.example.com",
        subdomainId: 12,
        changeType: 3,
        field: "webserver",
        previousValue: "nginx",
        newValue: "Apache",
      }],
      changesPagination: {
        page: 1,
        pageSize: 10,
        totalItems: 1,
        totalPages: 1,
        hasNext: false,
        hasPrevious: false,
      },
    });
  });

  test("infrastructure map keeps aggregate data and no longer accepts IP inventory pagination", () => {
    expect(InfrastructureMapQuerySchema.safeParse({ page: 1, pageSize: 50 }).success).toBe(false);
  });

  test("infrastructure map response contains aggregate collections only", async () => {
    const repository = {
      getInfrastructureMap: async () => ({
        scanId: 8,
        summary: {
          totalHosts: 377,
          totalIPs: 255,
          totalCountries: 3,
          totalRegions: 7,
          totalASNs: 5,
          totalProviders: 9,
          totalServers: 36,
          enrichedIPs: 255,
          nonCloudIPs: 245,
          cloudIPs: 10,
          hostingIPs: 10,
          proxyIPs: 0,
          directIPs: 245,
          unknownClassificationIPs: 0,
        },
        countries: [],
        regions: [],
        asns: [],
        servers: [],
        providers: [],
      }),
    };
    const service = new OrganizationService(
      repository as unknown as PostgresOrganizationRepository,
      {} as UserService,
    );

    const result = await service.getInfrastructureMap({
      organizationId: 5,
      tenantId: 2,
    });

    expect(result).toMatchObject({
      success: true,
      organizationId: 5,
      scanId: 8,
      summary: { totalIPs: 255, nonCloudIPs: 245 },
      countries: [],
      regions: [],
      asns: [],
      servers: [],
      providers: [],
    });
    expect(result).not.toHaveProperty("ipInventory");
  });
});
