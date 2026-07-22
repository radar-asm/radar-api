import type { OrganizationRow } from "../types";
import type { SQLiteOrganizationRepository } from "./repository";

export class OrganizationService {
  constructor(private repo: SQLiteOrganizationRepository) {}

  async findOrCreateOrganization(domain: string): Promise<number> {
    const res = await this.repo.findOrCreate(domain);
    return res;
  }

  async execute(domain: string, tenantId: number): Promise<boolean> {
    // 1. Buscamos la organización
    const org: null | OrganizationRow = await this.repo.findByDomain(domain);
    if (!org || !org.verification_token) return false;
    if (org.verified) {
      await this.repo.linkTenant(tenantId, org.id, "internal_owner");
      return true;
    }
    // 2. Validamos el reto contra el servidor remoto (.well-known)
    const isValid = await this.validateChallenge(domain, org.verification_token);

    if (isValid) {
      // 3. Transacción o llamadas al repo:
      // a) Marcar la organización como verificada
      await this.repo.markAsVerified(org.id);

      // b) Asignar al Tenant como dueño de esta organización
      await this.repo.linkTenant(tenantId, org.id, "internal_owner");

      return true;
    }

    return false;
  }

  private async validateChallenge(domain: string, expectedToken: string): Promise<boolean> {
    try {
      const res = await fetch(`https://${domain}/.well-known/radar.txt`, {
        headers: { "User-Agent": "Radar-Security-Scanner/1.0" },
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) return false;
      const remoteToken = (await res.text()).trim();
      return remoteToken === expectedToken;
    } catch {
      return false;
    }
  }
}
