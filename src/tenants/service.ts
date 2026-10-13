// src/tenants/service.ts
import type { GrantedRole, TenantRow, TenantType } from "../types";
import { PostgresTenantRepository } from "./repository";

export class TenantService {
  constructor(private tenantRepository: PostgresTenantRepository) {}

  // Busca el tenant completo (lo usás en el login para sacar el plan_tier)
  async getTenantById(tenantId: number): Promise<TenantRow | undefined> {
    return await this.tenantRepository.getTenantById(tenantId);
  }
  // Registra un nuevo tenant en el sistema
  async createTenant(name: string, tenantType: TenantType): Promise<number | bigint> {
    return await this.tenantRepository.createTenant({ name, tenantType });
  }

  // Vincula el tenant con una organización (infraestructura descubierta)
  async linkOrganization(
    tenantId: number,
    organizationId: number,
    userId: number,
    role?: GrantedRole,
  ): Promise<void> {
    return await this.tenantRepository.linkOrganization(tenantId, organizationId, userId, role);
  }

  // 🟢 LA LÓGICA DE NEGOCIO: ¿Tiene permitido escanear este mes?
  // sin usar
  async hasScanQuota(
    tenantId: number,
  ): Promise<{ allowed: boolean; current: number; max: number }> {
    const tenant = await this.tenantRepository.getTenantById(tenantId);
    if (!tenant) {
      throw new Error("Tenant no encontrado");
    }

    const currentScans = await this.tenantRepository.getMonthlyScanCount(tenantId);

    // Si es premium, barra libre, no hay límite
    if (tenant.plan_tier === "premium") {
      return { allowed: true, current: currentScans, max: Infinity };
    }

    // Regla de negocio para el plan Free (MVP: Máximo 3 escaneos)
    const MAX_FREE_SCANS = 3;
    const allowed = currentScans < MAX_FREE_SCANS;

    return { allowed, current: currentScans, max: MAX_FREE_SCANS };
  }
}
