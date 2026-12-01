import type {
  GrantedRole,
  InvitationRow,
  MemberDTO,
  OrganizationRow,
} from "../types";
import { type PostgresOrganizationRepository } from "./repository";
import { ForbiddenError, InvalidStateError, NotFoundError } from "../errors";
import type { UserService } from "../users/service";
import { Errors } from "../../helpers/errorHelper";
import type { EmailService } from "../../helpers/emailService";
import type { CveInventoryQuery, CveInventoryResponse } from "./cveInventory.types";
import type { AuthorizationCache } from "../auth/authorizationCache";

export class OrganizationService {
  constructor(
    private repo: PostgresOrganizationRepository,
    private userService: UserService,
    private emailService: EmailService,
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
    if (targetUser.tenant_type !== undefined && targetUser.tenant_type !== "mssp_auditor") {
      throw Errors.BadRequest("Only mssp Auditors users can be added to organizations");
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
   * - CÓMO: Genera un token con vencimiento, persiste su rol y origen, y envía el correo de forma no bloqueante.
   * - PARA QUÉ: Permite incorporar usuarios externos sin exigir que pertenezcan previamente al tenant.
   */
  async createInvitation(
    tenantId: number,
    organizationId: number,
    email: string,
    role: GrantedRole,
    invitedByUserId: number,
  ): Promise<{ id: number; token: string } | null> {
    const token = `invite-${crypto.randomUUID()}`;
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(); // 7 days
    const normalizedEmail = email.trim().toLowerCase();
    const id = await this.repo.createInvitation(
      tenantId,
      organizationId,
      normalizedEmail,
      token,
      role,
      invitedByUserId,
      expiresAt,
    );
    if (id === null) {
      throw Errors.BadRequest(
        "There is already a pending invitation for this email in this organization.",
      );
    }

    const numericId = Number(id);
    const acceptUrl = `${process.env.FRONTEND_URL || `http://localhost:${3000}`}/api/org/invite/accept?token=${token}`;

    try {
      // 2. Intentamos enviar el correo
      await this.emailService.sendInvitationEmail(normalizedEmail, token, acceptUrl);

      return { id: numericId, token };
    } catch (emailError) {
      console.error(
        "[CreateInvitation] Error enviando email de invitación, borrando registro huérfano...",
        emailError,
      );

      // Si el correo falla, borramos la invitación para que no quede fantasma
      await this.revokeInvitationByToken(token, tenantId, organizationId);

      throw Errors.InternalError("Failed to send invitation email. Please try again.");
    }
  }

  async listPendingInvitations(tenantId: number, organizationId: number): Promise<InvitationRow[]> {
    const rows = await this.repo.findPendingInvitations(tenantId, organizationId);
    return rows;
  }

  async revokeInvitationByToken(
    token: string,
    tenantId: number,
    organizationId: number,
  ): Promise<boolean> {
    const invite = await this.repo.findInvitationByToken(token);
    if (!invite) throw new NotFoundError("Invitación no encontrada");
    if (invite.tenant_id !== tenantId || invite.organization_id !== organizationId)
      throw new ForbiddenError("No puede revocar invitaciones de otra organización");
    if (invite.status !== "PENDING")
      throw new InvalidStateError("Solo las invitaciones PENDING pueden revocarse");
    const revoked = await this.repo.revokeInvitation(invite.id);
    return revoked;
  }

  async rejectInvitation(token: string, rejectingUserEmail: string): Promise<boolean> {
    const invite = await this.repo.findInvitationByToken(token);
    if (!invite) throw new NotFoundError("Invitación no encontrada");
    if (invite.email.trim().toLowerCase() !== rejectingUserEmail.trim().toLowerCase())
      throw new ForbiddenError("Solo el destinatario puede rechazar su invitación");
    if (invite.status !== "PENDING")
      throw new InvalidStateError("Solo las invitaciones PENDING pueden rechazarse");
    const rejected = await this.repo.markInvitationRejected(invite.id);
    return rejected;
  }

  /**
   * Acepta una invitación y crea la membresía correspondiente.
   *
   * @description
   * - QUÉ: Representa la transición de una invitación válida a una relación activa con la organización.
   * - CÓMO: Verifica destinatario, estado y vencimiento, vincula el usuario y marca el token como usado.
   * - PARA QUÉ: Concede acceso de forma verificable y evita aceptar invitaciones expiradas o ajenas.
   */
  async acceptInvitation(
    token: string,
    acceptingUserId: number,
    acceptingUserEmail: string,
  ): Promise<boolean> {
    const invite = await this.repo.findInvitationByToken(token);
    if (!invite) throw new NotFoundError("Invitación no encontrada");
    if (invite.email.trim().toLowerCase() !== acceptingUserEmail.trim().toLowerCase())
      throw new ForbiddenError("Solo el destinatario puede aceptar su invitación");

    if (invite.status !== "PENDING")
      throw new InvalidStateError("Solo las invitaciones PENDING pueden aceptarse");
    const expiresAt = invite.expires_at ? new Date(invite.expires_at) : null;

    if (expiresAt && expiresAt < new Date())
      throw new InvalidStateError("La invitación ha expirado");

    // Link tenant to organization pasando el invited_by
    await this.repo.linkTenant(
      invite.tenant_id,
      invite.organization_id,
      acceptingUserId,
      invite.role,
      invite.invited_by, // 👈 AQUÍ RECUPERAMOS EL ID DEL INVITADOR
    );

    // Invalidate even if the invitation status update loses a concurrent race:
    // linkTenant has already changed the authorization state.
    this.authorizationCache?.invalidateUser(acceptingUserId, invite.tenant_id);

    // Mark invitation accepted
    return this.repo.markInvitationAccepted(invite.id, acceptingUserId);
  }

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
}
