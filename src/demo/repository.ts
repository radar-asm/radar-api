import type { PostgresDatabase } from "../../infra/postgres";
import type { GrantedRole, PlanTier, TenantType, UserRole, UserStatus } from "../types";

export type DemoUserRow = {
  userId: number;
  email: string;
  role: UserRole;
  userStatus: UserStatus;
  tenantId: number;
  tenantType: TenantType;
  planTier: PlanTier;
};

export type DemoMembershipRow = {
  organizationId: number;
  rootDomain: string;
  grantedRole: GrantedRole;
  /** True when any non-demo tenant is also linked to this organization. */
  sharedWithNonDemoTenant: boolean;
};

export interface DemoRepository {
  findDemoUsers(): Promise<DemoUserRow[]>;
  findMemberships(userId: number): Promise<DemoMembershipRow[]>;
}

export class PostgresDemoRepository implements DemoRepository {
  constructor(private db: PostgresDatabase) {}

  /** Returns at most two users of the demo tenant, so callers can detect an ambiguous setup. */
  async findDemoUsers(): Promise<DemoUserRow[]> {
    return this.db
      .prepare(
        `SELECT u.id AS "userId", u.email, u.role, u.status AS "userStatus",
           t.id AS "tenantId", t.tenant_type AS "tenantType", t.plan_tier AS "planTier"
         FROM tenants t
         JOIN users u ON u.tenant_id = t.id
         WHERE t.is_demo = TRUE
         ORDER BY u.id
         LIMIT 2`,
      )
      .all<DemoUserRow>();
  }

  async findMemberships(userId: number): Promise<DemoMembershipRow[]> {
    return this.db
      .prepare(
        `SELECT membership.organization_id AS "organizationId", o.root_domain AS "rootDomain",
           membership.granted_role AS "grantedRole",
           EXISTS (
             SELECT 1 FROM tenant_organizations other
             JOIN tenants other_tenant ON other_tenant.id = other.tenant_id
             WHERE other.organization_id = membership.organization_id
               AND other_tenant.is_demo = FALSE
           ) AS "sharedWithNonDemoTenant"
         FROM tenant_organizations membership
         JOIN organizations o ON o.id = membership.organization_id
         WHERE membership.user_id = $1`,
      )
      .all<DemoMembershipRow>(userId);
  }
}
