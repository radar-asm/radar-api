import type { GrantedRole, MemberDTO, OrganizationRow } from "../types";
import { type PostgresOrganizationRepository } from "./repository";
import type { UserService } from "../users/service";
import { Errors } from "../../helpers/errorHelper";
import type { CveInventoryQuery, CveInventoryResponse } from "./cveInventory.types";
import type {
  ActionableFindingsPageQuery,
  ActionableFindingsResponse,
} from "./actionableFindings.types";
import type { AuthorizationCache } from "../auth/authorizationCache";
import type { InfrastructureMapQuery, InfrastructureMapResponse } from "./infrastructureMap.types";

export class OrganizationService {
  constructor(
    private repo: PostgresOrganizationRepository,
    private userService: UserService,
    private authorizationCache?: AuthorizationCache,
  ) {}

  async getCveInventory(query: CveInventoryQuery): Promise<CveInventoryResponse> {
    const [summary, paginatedItems] = await Promise.all([
      this.repo.getCveInventorySummary(query.organizationId, query.tenantId),
      this.repo.getCveInventoryItems(query),
    ]);

    return {
      success: true,
      organizationId: query.organizationId,
      summary,
      data: paginatedItems.items,
      pagination: {
        page: query.page,
        pageSize: query.pageSize,
        totalItems: paginatedItems.totalItems,
        totalPages: Math.ceil(paginatedItems.totalItems / query.pageSize),
      },
    };
  }

  async getActionableFindings(
    query: ActionableFindingsPageQuery,
  ): Promise<ActionableFindingsResponse> {
    const findings = await this.repo.getActionableFindings(query);
    const createPagination = (
      page: number,
      totalItems: number,
    ): ActionableFindingsResponse["exposedPortsPagination"] => ({
      page,
      pageSize: query.pageSize,
      totalItems,
      totalPages: Math.ceil(totalItems / query.pageSize),
      hasNext: page * query.pageSize < totalItems,
      hasPrevious: page > 1,
    });

    return {
      success: true,
      organizationId: query.organizationId,
      scanId: findings.scanId,
      summary: findings.summary,
      exposedPorts: findings.exposedPorts,
      exposedPortsPagination: createPagination(query.portsPage, findings.exposedPortsTotal),
      cves: findings.cves,
      ipDistribution: findings.ipDistribution,
      ipDistributionPagination: createPagination(query.ipsPage, findings.ipDistributionTotal),
      changes: findings.changes,
      changesPagination: createPagination(query.changesPage, findings.changesTotal),
    };
  }

  async findOrCreateOrganization(domain: string): Promise<number> {
    const res = await this.repo.findOrCreate(domain);
    return res;
  }
  async findOrg(domain: string): Promise<OrganizationRow | null> {
    const org: null | OrganizationRow = await this.repo.findByDomain(domain);
    return org;
  }
  async findOrgByDomainAndCreateOrgToken(domain: string): Promise<OrganizationRow | null> {
    const orgFound = await this.findOrg(domain);
    if (!orgFound) {
      console.log("NO HAY ORGANIZACION, CREANDO ORGANIZACION");
      const newOrg = await this.findOrCreateOrganization(domain);
      console.log("RESULTADO DLE INTENTO DE CREAR ORGANIZACION", newOrg);
      return await this.findOrg(domain);
    }
    if (orgFound.verified === 0 || !orgFound.verification_token) {
      await this.createOrgToken(domain);
      return orgFound;
    }
    return orgFound;
  }

  /**
   * Activates an organization and grants its first owner.
   * The self-hosted installation administrator is responsible for authorizing scans.
   */
  async validateOwnership(params: {
    domain: string;
    tenantId: number;
    userId: number;
  }): Promise<boolean> {
    const claimed = await this.repo.claimOwnership(params.domain, params.tenantId, params.userId);
    if (claimed) this.authorizationCache?.invalidateUser(params.userId, params.tenantId);
    return claimed;
  }

  /**
   * Cambia el rol de un miembro dentro del límite de tenant y organización.
   *
   * @description
   * - QUÉ: Representa una mutación controlada de privilegios de membresía.
   * - CÓMO: Delega la actualización al repositorio usando tenant, organización, usuario y nuevo rol.
   * - PARA QUÉ: Mantiene actualizado quién puede consultar o administrar los recursos organizacionales.
   */
  async updateMemberRole(
    tenantId: number,
    organizationId: number,
    userId: number,
    newRole: GrantedRole,
  ): Promise<boolean> {
    const updatedUserRole = await this.repo.updateMemberRole(
      tenantId,
      organizationId,
      userId,
      newRole,
    );
    if (updatedUserRole) this.authorizationCache?.invalidateUser(userId, tenantId);
    return updatedUserRole;
  }
  async createOrgToken(domain: string): Promise<number> {
    const token = await this.repo.createToken(domain);
    return Number(token);
  }
  /**
   * Agrega un usuario existente como miembro de una organización.
   *
   * @description
   * - QUÉ: Representa la incorporación de un auditor o colaborador a un ámbito organizacional.
   * - CÓMO: Persiste la relación con tenant, rol y autor de la invitación para conservar trazabilidad.
   * - PARA QUÉ: Habilita el trabajo compartido sin perder aislamiento ni auditoría de permisos.
   */
  async addMember(
    tenantId: number,
    organizationId: number,
    newRole: GrantedRole,
    invitedByUserId: number,
    invitedEmail: string,
  ): Promise<boolean> {
    const targetUser = await this.userService.findUserByEmail(invitedEmail);
    if (!targetUser) {
      throw Errors.NotFound("user not found with that email");
    }
    if (targetUser.tenant_id !== tenantId) {
      throw Errors.BadRequest("Users must belong to this self-hosted installation");
    }
    const added = await this.repo.addMember(
      tenantId,
      organizationId,
      targetUser.id,
      newRole,
      invitedByUserId,
    );
    if (added) this.authorizationCache?.invalidateUser(targetUser.id, tenantId);
    return added;
  }
  async getMembers(organizationId: number, tenantId: number): Promise<MemberDTO[]> {
    const members = await this.repo.getAllMembersByOrgId(organizationId, tenantId);
    return members;
  }

  /**
   * Crea una invitación temporal para sumar un usuario a una organización.
   *
   * @description
   * - QUÉ: Representa una autorización pendiente de aceptación para una dirección de email.
   * - CÓMO: Genera un token con vencimiento, persiste su rol y origen y devuelve el token para compartirlo manualmente.
   * - PARA QUÉ: Permite incorporar usuarios externos sin exigir que pertenezcan previamente al tenant.
   */
  async findUserOrganizationByDomain(
    domain: string,
    userId: number,
    tenantId: number,
  ): Promise<
    | {
        organization_id: number;
        root_domain: string;
        verified: number;
        granted_role: string;
      }
    | undefined
  > {
    const isUserFoundedInOrganization = await this.repo.findUserOrganizationByDomain(
      domain,
      userId,
      tenantId,
    );
    return isUserFoundedInOrganization;
  }

  async findOrCreateUnverifiedOrg(
    domain: string,
    _tenantId: number,
    _userId: number,
  ): Promise<number> {
    const org = await this.repo.findByDomain(domain);

    if (org) {
      return org.id;
    }

    // Se crea la organización global sin asignarla a ningún miembro
    return this.repo.createUnverifiedOrg(domain);
  }

  async getInfrastructureMap(query: InfrastructureMapQuery): Promise<InfrastructureMapResponse> {
    const result = await this.repo.getInfrastructureMap(query);
    return {
      success: true as const,
      organizationId: query.organizationId,
      scanId: result?.scanId ?? null,
      generatedAt: new Date().toISOString(),
      summary: result?.summary ?? {
        totalHosts: 0, totalIPs: 0, totalCountries: 0, totalRegions: 0,
        totalASNs: 0, totalProviders: 0, totalServers: 0, enrichedIPs: 0,
        nonCloudIPs: 0, cloudIPs: 0, hostingIPs: 0, proxyIPs: 0, directIPs: 0,
        unknownClassificationIPs: 0,
      },
      countries: result?.countries ?? [],
      regions: result?.regions ?? [],
      asns: result?.asns ?? [],
      servers: result?.servers ?? [],
      providers: result?.providers ?? [],
      ipInventory: result?.ipInventory ?? {
        items: [],
        pagination: {
          page: query.page, pageSize: query.pageSize, totalItems: 0,
          totalPages: 0, hasNext: false, hasPrevious: query.page > 1,
        },
      },
    };
  }
}
