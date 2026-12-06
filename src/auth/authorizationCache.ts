import type { OrganizationMemberRole, UserStatus } from "../types";

export interface AuthorizationState {
  userStatus: UserStatus;
  memberships: OrganizationMemberRole[];
}

type AuthorizationStateLoader = (
  userId: number,
  tenantId: number,
) => Promise<AuthorizationState | null>;

type CacheEntry = {
  state: AuthorizationState | null;
  expiresAt: number;
};

/**
 * Process-local cache for authorization state.
 *
 * PostgreSQL remains the source of truth. Entries expire after a short TTL and
 * are explicitly invalidated by services whenever membership permissions change.
 */
export class AuthorizationCache {
  private readonly entries = new Map<string, CacheEntry>();
  private readonly pending = new Map<string, Promise<AuthorizationState | null>>();

  constructor(
    private readonly loadState: AuthorizationStateLoader,
    private readonly ttlMs = 30_000,
    private readonly maxEntries = 5_000,
  ) {}

  private getKey(userId: number, tenantId: number): string {
    return `${tenantId}:${userId}`;
  }

  async get(userId: number, tenantId: number): Promise<AuthorizationState | null> {
    const key = this.getKey(userId, tenantId);
    const cached = this.entries.get(key);

    if (cached && cached.expiresAt > Date.now()) {
      return cached.state;
    }

    this.entries.delete(key);

    const pendingLoad = this.pending.get(key);
    if (pendingLoad) return pendingLoad;

    const load = this.loadState(userId, tenantId);
    this.pending.set(key, load);

    try {
      const state = await load;
      if (this.pending.get(key) === load) {
        this.entries.set(key, {
          state,
          expiresAt: Date.now() + this.ttlMs,
        });

        while (this.entries.size > this.maxEntries) {
          const oldestKey = this.entries.keys().next().value;
          if (oldestKey === undefined) break;
          this.entries.delete(oldestKey);
        }
      }

      return state;
    } finally {
      if (this.pending.get(key) === load) {
        this.pending.delete(key);
      }
    }
  }

  async getMembership(
    userId: number,
    tenantId: number,
    organizationId: number,
  ): Promise<OrganizationMemberRole | null> {
    const state = await this.get(userId, tenantId);
    return (
      state?.memberships.find((membership) => membership.organizationId === organizationId) ?? null
    );
  }

  invalidateUser(userId: number, tenantId: number): void {
    const key = this.getKey(userId, tenantId);
    this.entries.delete(key);
    this.pending.delete(key);
  }

  clear(): void {
    this.entries.clear();
  }
}
