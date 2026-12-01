import { SignJWT } from "jose";
import { AppError } from "../../helpers/errorHelper";
import { GUEST_SESSION_EXPIRATION_SECONDS, JWT_SECRET } from "../auth";
import type { PlanTier, TenantType, UserRole } from "../types";
import type { DemoRepository } from "./repository";

export type DemoIdentity = {
  userId: number;
  email: string;
  role: UserRole;
  tenantId: number;
  tenantType: TenantType;
  planTier: PlanTier;
  organizationId: number;
  rootDomain: string;
};

export type GuestSession = {
  token: string;
  expiresIn: number;
  identity: DemoIdentity;
};

const demoUnavailable = (reason: string): AppError => {
  console.error(`[DEMO] Guest sessions disabled: ${reason}`);
  return new AppError(
    "DEMO_UNAVAILABLE",
    "The demo workspace is not available right now. Please try again later.",
    503,
  );
};

/**
 * Issues short-lived, read-only sessions for the public demo identity.
 *
 * @description
 * - QUÉ: Resuelve la única identidad del tenant demo y firma un JWT de invitado.
 * - CÓMO: Valida que la identidad esté aislada (un solo usuario activo, una sola org como viewer,
 *   org no compartida con tenants reales) y falla cerrado ante cualquier desvío.
 * - PARA QUÉ: Un visitante anónimo nunca puede obtener una sesión sobre datos de clientes reales.
 */
export class DemoSessionService {
  private cachedIdentity: { value: DemoIdentity; expiresAt: number } | null = null;

  constructor(
    private repository: DemoRepository,
    private options: {
      sessionSeconds?: number;
      identityCacheMs?: number;
      now?: () => number;
    } = {},
  ) {}

  private now(): number {
    return (this.options.now ?? Date.now)();
  }

  async resolveIdentity(): Promise<DemoIdentity> {
    const cached = this.cachedIdentity;
    if (cached && cached.expiresAt > this.now()) return cached.value;

    const users = await this.repository.findDemoUsers();
    if (users.length !== 1) throw demoUnavailable(`expected 1 demo user, found ${users.length}`);
    const user = users[0]!;
    if (user.role !== "user") throw demoUnavailable("demo user has an elevated platform role");
    if (user.userStatus !== "active") throw demoUnavailable("demo user is not active");

    const memberships = await this.repository.findMemberships(user.userId);
    if (memberships.length !== 1) {
      throw demoUnavailable(`expected 1 demo membership, found ${memberships.length}`);
    }
    const membership = memberships[0]!;
    if (membership.grantedRole !== "viewer") {
      throw demoUnavailable("demo membership must be 'viewer'");
    }
    if (membership.sharedWithNonDemoTenant) {
      throw demoUnavailable("demo organization is linked to a non-demo tenant");
    }

    const identity: DemoIdentity = {
      userId: user.userId,
      email: user.email,
      role: user.role,
      tenantId: user.tenantId,
      tenantType: user.tenantType,
      planTier: user.planTier,
      organizationId: membership.organizationId,
      rootDomain: membership.rootDomain,
    };
    this.cachedIdentity = {
      value: identity,
      expiresAt: this.now() + (this.options.identityCacheMs ?? 60_000),
    };
    return identity;
  }

  async issueGuestSession(): Promise<GuestSession> {
    const identity = await this.resolveIdentity();
    const expiresIn = this.options.sessionSeconds ?? GUEST_SESSION_EXPIRATION_SECONDS;
    const issuedAt = Math.floor(this.now() / 1000);

    const token = await new SignJWT({
      userId: identity.userId,
      tenantId: identity.tenantId,
      email: identity.email,
      role: identity.role,
      tenant_type: identity.tenantType,
      planTier: identity.planTier,
      userStatus: "active",
      purpose: "session",
      sessionKind: "guest",
      readOnly: true,
    })
      .setProtectedHeader({ alg: "HS256" })
      .setJti(crypto.randomUUID())
      .setIssuedAt(issuedAt)
      .setExpirationTime(issuedAt + expiresIn)
      .sign(JWT_SECRET);

    return { token, expiresIn, identity };
  }
}
