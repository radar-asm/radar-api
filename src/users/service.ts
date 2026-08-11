import { Database } from "bun:sqlite";
import { type SQLiteUserRepository } from "./repository";
import { type SQLiteOrganizationRepository } from "../organizations/repository";
import type {
  GrantedRole,
  OrganizationRow,
  TenantRow,
  TenantType,
  UserRow,
  UserSessionPayload,
} from "../types";
import { type SQLiteTenantRepository } from "../tenants/repository";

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
  }): Promise<{ tenantId: number; orgId: number | null }> {
    const hashedPassword = await Bun.password.hash(password, {
      algorithm: "bcrypt",
      cost: 10,
    });

    const transaction = this.db.transaction(
      async (): Promise<{ tenantId: number; orgId: number | null }> => {
        const tenantId = await this.tenantRepo.createTenant({
          name: companyName,
          tenantType: tenantType,
        });
        const userId = Number(
          await this.userRepo.createNewUser({
            tenant_id: Number(tenantId),
            email,
            password_hash: hashedPassword,
          }),
        );

        if (tenantType === "company_internal") {
          const orgId = await this.orgRepo.findOrCreate(domainRoot);

          await this.tenantRepo.linkOrganization(
            Number(tenantId),
            Number(orgId),
            userId,
            "internal_owner",
          );

          return { tenantId, orgId };
        }

        return { tenantId, orgId: null };
      },
    );

    return transaction();
  }

  async findUserByEmail(email: string): Promise<UserRow | undefined> {
    const isUser = await this.userRepo.findUserByEmail(email);
    if (isUser) {
      return isUser;
    }
    return isUser;
  }
  async getTenantById(tenantId: number): Promise<TenantRow | undefined> {
    const tenant = await this.tenantRepo.getTenantById(tenantId);
    return tenant;
  }
  async getUserById(userId: number): Promise<UserSessionPayload | undefined> {
    const user = await this.userRepo.getUserSessionData(userId);
    return user;
  }

  async activateUser(userId: number): Promise<void> {
    await this.userRepo.activateUser(userId);
  }

  async getTenantOrganizations(
    tenantId: number,
    userId: number,
  ): Promise<
    Array<{
      organization_id: number;
      organization_name: string;
      root_domain: string;
      verified: number;
      granted_role: GrantedRole;
    }>
  > {
    return await this.tenantRepo.getUserOrganizations(tenantId, userId);
  }
}
