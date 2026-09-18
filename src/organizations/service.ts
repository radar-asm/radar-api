import type { GrantedRole, InvitationRow, MemberDTO, OrganizationRow } from "../types";
import { type SQLiteOrganizationRepository } from "./repository";
import { emailService } from "../../helpers/emailService";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain";
import { ForbiddenError, InvalidStateError, NotFoundError } from "../errors";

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
interface CloudflareDnsResponse {
  Status: number;
  TC: boolean;
  RD: boolean;
  RA: boolean;
  AD: boolean;
  CD: boolean;
  Question?: Array<{ name: string; type: number }>;
  Answer?: DnsAnswer[];
}

export class OrganizationService {
  constructor(private repo: SQLiteOrganizationRepository) {}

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
  async findOrCreateOrganization(domain: string): Promise<number> {
    const normalizedDomain = normalizeOrgDomain(domain);
    const res = await this.repo.findOrCreate(normalizedDomain || domain);
    return res;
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

  async findOrg(domain: string): Promise<OrganizationRow | null> {
    const normalizedDomain = normalizeOrgDomain(domain);
    const org: null | OrganizationRow = await this.repo.findByDomain(normalizedDomain || domain);
    return org;
  }

  async validateOwnership(params: ValidateOwnershipParams): Promise<boolean> {
    const { domain, tenantId, userId, method, demoBypass } = params;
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
    } catch (e) {
      throw new Error("something went wrong");
    }
  }

  async updateMemberRole(
    tenantId: number,
    organizationId: number,
    userId: number,
    newRole: GrantedRole,
  ): Promise<boolean> {
    const updatedUserRole = await this.repo.updateMemberRole(
      tenantId,
      userId,
      organizationId,
      newRole,
    );
    return updatedUserRole;
  }
  async addMember(
    tenantId: number,
    organizationId: number,
    guestUserId: number,
    newRole: GrantedRole,
    invitedByUserId: number,
  ): Promise<boolean> {
    const added = await this.repo.addMember(
      tenantId,
      organizationId,
      guestUserId,
      newRole,
      invitedByUserId,
    );
    return added;
  }
  async getMembers(organizationId: number, tenantId: number): Promise<MemberDTO[]> {
    const members = await this.repo.getAllMembersByOrgId(organizationId, tenantId);
    return members;
  }

  async createInvitation(
    tenantId: number,
    organizationId: number,
    email: string,
    role: GrantedRole,
    invitedByUserId: number,
  ): Promise<{ id: number; token: string } | null> {
    const token = `invite-${crypto.randomUUID()}`;
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(); // 7 days
    const id = await this.repo.createInvitation(
      tenantId,
      organizationId,
      email,
      token,
      role,
      invitedByUserId,
      expiresAt,
    );

    // Send invitation email (best-effort)
    try {
      await emailService.sendInvitationEmail(email, token, undefined);
    } catch (e) {
      console.error("[OrganizationService.createInvitation] Email send failed", e);
    }

    return { id: Number(id), token };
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
    if (invite.email !== rejectingUserEmail)
      throw new ForbiddenError("Solo el destinatario puede rechazar su invitación");
    if (invite.status !== "PENDING")
      throw new InvalidStateError("Solo las invitaciones PENDING pueden rechazarse");
    const rejected = await this.repo.markInvitationRejected(invite.id);
    return rejected;
  }

  async acceptInvitation(
    token: string,
    acceptingUserId: number,
    acceptingUserEmail: string,
  ): Promise<boolean> {
    const invite = await this.repo.findInvitationByToken(token);
    if (!invite) throw new NotFoundError("Invitación no encontrada");
    if (invite.email !== acceptingUserEmail)
      throw new ForbiddenError("Solo el destinatario puede aceptar su invitación");

    if (invite.status !== "PENDING")
      throw new InvalidStateError("Solo las invitaciones PENDING pueden aceptarse");
    const expiresAt = invite.expires_at ? new Date(invite.expires_at) : null;

    if (expiresAt && expiresAt < new Date())
      throw new InvalidStateError("La invitación ha expirado");

    // Link tenant to organization
    await this.repo.linkTenant(
      invite.tenant_id,
      invite.organization_id,
      acceptingUserId,
      invite.role,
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
    tenantId: number,
    userId: number,
  ): Promise<number> {
    const org = await this.repo.findByDomain(domain);

    if (org) {
      return org.id;
    }

    // Se crea la organización global sin asignarla a ningún miembro
    return this.repo.createUnverifiedOrg(domain);
  }
}
