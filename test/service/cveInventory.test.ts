import { describe, expect, test } from "bun:test";
import { requireOrgRole } from "../../middlewares/orgrole";
import { OrganizationController } from "../../src/organizations/controller";
import {
  CveInventoryResponseSchema,
  type CveInventoryResponse,
} from "../../src/organizations/cveInventory.types";
import type { OrganizationService } from "../../src/organizations/service";
import type { AuthContext, GrantedRole, OrgAuthContext } from "../../src/types";
import type { UserService } from "../../src/users/service";

const organizationId = 42;
const tenantId = 7;
const userId = 11;

function makeAuthContext(): AuthContext {
  return {
    userId,
    tenantId,
    role: "user",
    planTier: "premium",
    userStatus: "active",
    tenant_type: "mssp_auditor",
  };
}

function createMembershipRepository(
  role: GrantedRole | null,
  memberTenantId = tenantId,
): { getMemberRole } {
  return {
    getMemberRole: (
      requestedUserId: number,
      requestedOrganizationId: number,
      requestedTenantId: number,
    ) => {
      if (
        requestedUserId !== userId ||
        requestedOrganizationId !== organizationId ||
        requestedTenantId !== memberTenantId ||
        role === null
      ) {
        return null;
      }

      return {
        grantedRole: role,
        orgDomain: "example.com",
        organizationId,
      };
    },
  };
}

describe("Organization CVE inventory", () => {
  test("only organization members with read access can pass authorization", async () => {
    for (const role of ["viewer", "internal_owner", "external_auditor"] as const) {
      const middleware = requireOrgRole(
        ["viewer", "internal_owner", "external_auditor"],
        createMembershipRepository(role),
      );
      const request = new Request(
        `https://api.radar.test/api/org/cve-inventory?orgId=${organizationId}`,
      );
      const result = await middleware(request, makeAuthContext());

      expect(result.errorResponse).toBeUndefined();
      expect(result.newContext?.orgId).toBe(organizationId);
      expect(result.newContext?.orgRole).toBe(role);
    }
  });

  test("unauthenticated requests are rejected", async () => {
    const middleware = requireOrgRole(
      ["viewer", "internal_owner", "external_auditor"],
      createMembershipRepository("viewer"),
    );
    const request = new Request(
      `https://api.radar.test/api/org/cve-inventory?orgId=${organizationId}`,
    );
    const result = await middleware(request, undefined);

    expect(result.errorResponse?.status).toBe(401);
    expect(result.newContext).toBeUndefined();
  });

  test("banned, non-members and members from another tenant are denied", async () => {
    const request = new Request(
      `https://api.radar.test/api/org/cve-inventory?orgId=${organizationId}`,
    );
    const deniedRoles: Array<GrantedRole | null> = ["banned", null];

    for (const role of deniedRoles) {
      const middleware = requireOrgRole(
        ["viewer", "internal_owner", "external_auditor"],
        createMembershipRepository(role),
      );
      const result = await middleware(request, makeAuthContext());
      expect(result.errorResponse?.status).toBe(403);
      expect(result.newContext).toBeUndefined();
    }

    const otherTenantMiddleware = requireOrgRole(
      ["viewer", "internal_owner", "external_auditor"],
      createMembershipRepository("viewer", tenantId + 1),
    );
    const otherTenantResult = await otherTenantMiddleware(request, makeAuthContext());

    expect(otherTenantResult.errorResponse?.status).toBe(403);
    expect(otherTenantResult.newContext).toBeUndefined();
  });

  test("returns the organization-wide summary and the requested CVE page", async () => {
    const expectedResponse: CveInventoryResponse = {
      success: true,
      organizationId,
      summary: {
        totalUniqueCves: 1,
        bySeverity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
        topTechnologies: [{ technology: "Apache/2.4.6", cveCount: 1, affectedSubdomainsCount: 1 }],
      },
      data: [
        {
          cveId: "CVE-2026-59797",
          severity: "CRITICAL",
          score: 9.8,
          description: "Improper privilege management.",
          affectedSubdomainsCount: 1,
          sampleHosts: ["app.example.com"],
          detectedTechnologies: ["Apache/2.4.6"],
          firstSeenAt: "2026-11-27T10:00:00.000Z",
          lastSeenAt: "2026-11-27T10:00:00.000Z",
          affectedTargets: [
            {
              targetId: 101,
              scanId: 202,
              host: "app.example.com",
              ip: "192.0.2.10",
              statusCode: 200,
              webserver: "Apache/2.4.6",
              analysisConfidence: "high",
              ports: [{ port: 443, service: "https", version: null }],
              securityGaps: ["HSTS"],
              detectedAt: "2026-11-27T10:00:00.000Z",
            },
          ],
        },
      ],
      pagination: { page: 1, pageSize: 20, totalItems: 1, totalPages: 1 },
    };
    let receivedOrganizationQuery: unknown;

    const fakeService = {
      getCveInventory: (query: unknown): CveInventoryResponse => {
        receivedOrganizationQuery = query;
        return expectedResponse;
      },
    } as unknown as OrganizationService;

    const controller = new OrganizationController(fakeService, {} as UserService);
    const context: OrgAuthContext = {
      ...makeAuthContext(),
      orgId: organizationId,
      orgRole: "viewer",
      orgDomain: "example.com",
    };
    const request = new Request(
      `https://api.radar.test/api/org/cve-inventory?page=1&pageSize=20&severity=CRITICAL`,
    );

    const response = await controller.getCveInventory(request, context);
    const rawBody: unknown = await response.json();

    expect(response.status).toBe(200);
    expect(receivedOrganizationQuery).toEqual({
      organizationId,
      tenantId,
      page: 1,
      pageSize: 20,
      search: null,
      severity: "CRITICAL",
      technology: null,
    });
    expect(rawBody).toEqual(expectedResponse);

    const parsed = CveInventoryResponseSchema.parse(rawBody);
    expect(parsed.data[0]?.affectedTargets[0]?.ports[0]?.port).toBe(443);
    expect(parsed.pagination.totalItems).toBe(1);
  });

  test("rejects invalid pagination and severity filters", async () => {
    const controller = new OrganizationController({} as OrganizationService, {} as UserService);
    const context: OrgAuthContext = {
      ...makeAuthContext(),
      orgId: organizationId,
      orgRole: "viewer",
      orgDomain: "example.com",
    };
    const request = new Request(
      `https://api.radar.test/api/org/cve-inventory?page=0&pageSize=500&severity=SEVERE`,
    );

    const response = await controller.getCveInventory(request, context);

    expect(response.status).toBe(400);
  });
});
