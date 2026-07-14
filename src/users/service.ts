import { Database } from "bun:sqlite";
import type { SQLiteTenantRepository } from "../tenants/repository";
import type { SQLiteUserRepository } from "./repository";
import type { SQLiteOrganizationRepository } from "../organizations/repository";
import type { TenantType } from "../types";

export class UserService {
  constructor(
    private db: Database,
    private tenantRepo: SQLiteTenantRepository,
    private userRepo: SQLiteUserRepository,
    private orgRepo: SQLiteOrganizationRepository,
  ) {}

  async registerUser({
    email,
    password,
    companyName,
    tenantType,
    domainRoot,
  }: {
    email: string;
    password: string;
    companyName: string;
    tenantType: TenantType;
    domainRoot: string;
  }) {
    const hashedPassword = await Bun.password.hash(password, {
      algorithm: "bcrypt",
      cost: 10,
    });

    const transaction = this.db.transaction(async () => {
      const tenantId = await this.tenantRepo.createTenant({
        name: companyName,
        tenantType: tenantType,
      });
      await this.userRepo.createNewUser({
        tenant_id: Number(tenantId),
        email,
        password_hash: hashedPassword,
      });

      if (tenantType === "company_internal") {
        const orgId = await this.orgRepo.findOrCreate(domainRoot);

        await this.tenantRepo.linkOrganization(Number(tenantId), Number(orgId), "internal_owner");

        return { tenantId, orgId };
      }

      return { tenantId, orgId: null };
    });

    return transaction();
  }

  async findUserByEmail(email: string) {
    const isUser = await this.userRepo.findUserByEmail(email);
    if (isUser) {
      return isUser;
    }
    return isUser;
  }
  async getTenantById(tenantId: number) {
    const tenant = await this.tenantRepo.getTenantById(tenantId);
    return tenant;
  }
  async getUserById(userId: number) {
    const user = await this.userRepo.getUserSessionData(userId);
    return user;
  }
}
