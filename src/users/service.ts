import { SignJWT } from "jose";
import type { EmailService } from "../../helpers/emailService";
import { Errors } from "../../helpers/errorHelper";
import type { PostgresDatabase } from "../../infra/postgres";
import { JWT_SECRET, JWT_SESSION_EXPIRATION_SECONDS } from "../auth";
import { type PostgresOrganizationRepository } from "../organizations/repository";
import { type PostgresTenantRepository } from "../tenants/repository";
import type { GrantedRole, TenantRow, TenantType, UserRow, UserSessionPayload } from "../types";
import { type PostgresUserRepository } from "./repository";

export class UserService {
  constructor(
    private db: PostgresDatabase,
    private tenantRepo: PostgresTenantRepository,
    private userRepo: PostgresUserRepository,
    private orgRepo: PostgresOrganizationRepository,
    private emailService: EmailService,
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
    const userExists = await this.findUserByEmail(email);
    if (userExists) {
      throw Errors.BadRequest("An account with this email already exists");
    }
    // The demo organization must stay exclusive to the demo tenant.
    if (await this.tenantRepo.isDemoOrganizationDomain(domainRoot)) {
      throw Errors.BadRequest("This domain is reserved for the public demo.");
    }
    const hashedPassword = await Bun.password.hash(password, {
      algorithm: "bcrypt",
      cost: 10,
    });

    return this.db.transaction(async (): Promise<{ tenantId: number; orgId: number | null }> => {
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

        await this.tenantRepo.linkOrganization(Number(tenantId), Number(orgId), userId, "viewer");

        return { tenantId, orgId };
      }
      const verificationToken = await new SignJWT({
        tenantId: Number(tenantId),
        email: email,
        purpose: "email_verification",
      })
        .setProtectedHeader({ alg: "HS256" })
        .setIssuedAt()
        .setExpirationTime("24h")
        .sign(JWT_SECRET);

      await this.emailService.sendVerificationEmail(email, verificationToken);

      return { tenantId, orgId: null };
    });
  }

  async findUserByEmail(email: string): Promise<UserRow | undefined> {
    const isUser = await this.userRepo.findUserByEmail(email);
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

  async getTenantOrganizations(
    tenantId: number,
    userId: number,
    tenantType: TenantType,
  ): Promise<
    Array<{
      organization_id: number;
      organization_name: string;
      root_domain: string;
      verified: number;
      granted_role: GrantedRole;
      last_scan_id: number | null;
    }>
  > {
    return await this.tenantRepo.getUserOrganizations(tenantId, userId, tenantType);
  }
  async login(
    email: string,
    password: string,
  ): Promise<{ user: UserRow; tenant: TenantRow; jwt: string }> {
    const user = await this.findUserByEmail(email);
    if (!user) {
      throw Errors.NotFound();
    }
    console.log("[USER LOGGED IN:]", user);
    const isPasswordValid = await Bun.password.verify(password, user.password_hash);
    if (!isPasswordValid) {
      throw Errors.InvalidCredentials();
    }
    const tenant = await this.getTenantById(user.tenant_id);
    console.log("[TENANT y USER ID:]", tenant, user.id);
    if (!tenant) {
      throw Errors.InternalError();
    }
    // The demo identity is reachable only through the guest session endpoint.
    if (await this.tenantRepo.isDemoTenant(tenant.id)) {
      throw Errors.InvalidCredentials();
    }

    if (user.status !== "active") {
      throw Errors.UnauthorizedRole("Please confirm your email to sign in.");
    }
    const jwt = await new SignJWT({
      userId: user.id,
      tenantId: user.tenant_id,
      email: user.email,
      role: user.role,
      tenant_type: tenant?.tenant_type,
      planTier: tenant?.plan_tier,
      userStatus: user.status,
      purpose: "session",
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt()
      .setExpirationTime(`${JWT_SESSION_EXPIRATION_SECONDS}s`)
      .sign(JWT_SECRET);
    return { user, tenant, jwt };
  }
  // necesito encontrar un buen enviador de emails para integrar correctamente esto
  // y necesito rehacer el activateUser metodo en el repositorio

  // async activateUser(userId: number): Promise<void> {
  //   await this.userRepo.activateUser(userId);
  // }

  // async verifyEmail(purpose: string, tenantId: number, email: string): Promise<string> {
  //   if (purpose !== "email_verification") {
  //     throw Errors.BadRequest("The provided token is not valid for email verification.");
  //   }
  //   if (typeof tenantId !== "number" || tenantId <= 0 || typeof email !== "string") {
  //     throw Errors.BadRequest("Token payload structure is invalid.");
  //   }

  //   const user = await this.findUserByEmail(email);
  //   console.log("[USER FOUND BY EMAIL:]", { user });

  //   if (!user || user.tenant_id !== tenantId) {
  //     console.log("[USER NOT FOUND ERROR:]", user?.id, tenantId);
  //     throw Errors.BadRequest("User associated with this token was not found.");
  //   }

  //   if (user.status === "active") {
  //     return "already_verified";
  //   }

  //   await this.activateUser(user.id);
  //   console.log("[VALIDATING USER: Activated]");

  //   return "verified";
  // }
}
