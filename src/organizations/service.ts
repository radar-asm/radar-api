import type {
  CloudflareDnsResponse,
  GrantedRole,
  InvitationRow,
  MemberDTO,
  OrganizationRow,
  ValidateOwnershipParams,
} from "../types";
import { type PostgresOrganizationRepository } from "./repository";
import { ForbiddenError, InvalidStateError, NotFoundError } from "../errors";
import type { UserService } from "../users/service";
import { Errors } from "../../helpers/errorHelper";
import type { EmailService } from "../../helpers/emailService";
import type {
  CveInventoryQuery,
  CveInventoryResponse,
} from "./cveInventory.types";

export class OrganizationService {
  constructor(
    private repo: PostgresOrganizationRepository,
    private userService: UserService,
    private emailService: EmailService,
  ) {}

  private async validateChallenge(domain: string, expectedToken: string): Promise<boolean> {
    try {
      const res = await fetch(`https://${domain}/.well-known/radar.txt`, {
        headers: { "User-Agent": "Radar-Security-Scanner/1.0" },
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) return false;
      const remoteToken = (await res.text()).trim();
      return remoteToken === expectedToken;
    } catch (e) {
      console.log(e);
      return false;
    }
  }
  private async validateDnsChallenge(domain: string, expectedToken: string): Promise<boolean> {
    try {
      const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=TXT`;
      console.log("cloudflare url:", url);
      const res = await fetch(url, {
        headers: { Accept: "application/dns-json", "User-Agent": "Radar-Security-Scanner/1.0" },
        signal: AbortSignal.timeout(5000),
      });
      console.log({ res });
      if (!res.ok) return false;
      const json = (await res.json()) as CloudflareDnsResponse;
      const answers = json.Answer || [];
      for (const a of answers) {
        const data = typeof a.data === "string" ? a.data : String(a.data);
        const txt = data.replace(/^"|"$/g, "").trim();
        console.log("backend txt:", txt);
        if (txt === expectedToken) return true;
      }
      return false;
    } catch {
      return false;
    }
  }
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
   * Verifica que el solicitante controle el dominio y vincula la organización al tenant.
   *
   * @description
   * - QUÉ: Representa la prueba de ownership necesaria para administrar una organización.
   * - CÓMO: Reutiliza organizaciones verificadas o compara un token publicado por DNS o HTTP antes de marcar y vincular.
   * - PARA QUÉ: Impide reclamar dominios ajenos y habilita el alcance organizacional del tenant.
   */
  async validateOwnership(params: ValidateOwnershipParams): Promise<boolean> {
    const { domain, tenantId, userId, method } = params;
    try {
      // 1. Buscamos o creamos la organización
      const org = await this.repo.findByDomain(domain);
      console.log({ org });
      if (!org) return false;
      console.log("organizacion data:", org);
      // Si ya está verificada, simplemente vinculamos al tenant/usuario
      if (org.verified) {
        console.log("linkeando organizacion a tenant");
        await this.repo.linkTenant(tenantId, org.id, userId, "internal_owner");
        return true;
      }

      // 2. MODO DEMO / BYPASS CON DESLINDE DE RESPONSABILIDAD
      /*       if (demoBypass) { */
      /* const marked = await this.repo.markAsVerified(org.id); */
      /* const linked = await this.repo.linkTenant(tenantId, org.id, userId, "internal_owner"); */
      /* console.log({ marked, linked }); */
      /* return true; */
      /* } */

      let isValid = false;
      if (method === "dns") {
        isValid = await this.validateDnsChallenge(domain, org.verification_token!);
        console.log({ isValid });
      } else if (method === "http") {
        console.log("por validar el challenge http");
        isValid = await this.validateChallenge(domain, org.verification_token!);
        console.log({ isValid });
      }

      if (isValid) {
        await this.repo.markAsVerified(org.id);
        await this.repo.linkTenant(tenantId, org.id, userId, "internal_owner");
        return true;
      }

      return false;
    } catch (error) {
      throw new Error("something went wrong", { cause: error });
    }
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

    // Mark invitation accepted
    const accepted = await this.repo.markInvitationAccepted(invite.id, acceptingUserId);
    return accepted;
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
