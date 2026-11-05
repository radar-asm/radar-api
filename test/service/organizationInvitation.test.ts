import { expect, test } from "bun:test";
import { OrganizationService } from "../../src/organizations/service";


test("organization invitation happy path: create/list/reject/revoke/accept", async () => {
 const state = {
  invitations: [] as Array<{
    id: number;
    tenant_id: number;
    organization_id: number;
    email: string;
    token: string;
    role: string;
    status: "PENDING" | "ACCEPTED" | "REJECTED" | "REVOKED";
    invited_by: number | null;
    accepted: number;
    accepted_by: number | null;
    expires_at: string | null;
    created_at: string;
  }>,
  memberships: [] as Array<{ tenantId: number; organizationId: number; userId: number; role: string }>,
}

  const repo = {
    createInvitation: async (
      tenantId: number,
      organizationId: number,
      email: string,
      token: string,
      role: string,
      invitedByUserId: number,
      expiresAt: string | null,
    ) => {
      const normalizedEmail = email.trim().toLowerCase();
      const pendingExists = state.invitations.some(
        (invite) =>
          invite.tenant_id === tenantId &&
          invite.organization_id === organizationId &&
          invite.email.toLowerCase() === normalizedEmail &&
          invite.status === "PENDING",
      );
      if (pendingExists) return null;

      const invite = {
        id: state.invitations.length + 1,
        tenant_id: tenantId,
        organization_id: organizationId,
        email: normalizedEmail,
        token,
        role,
        status: "PENDING" as const,
        invited_by: invitedByUserId,
        accepted: 0,
        accepted_by: null,
        expires_at: expiresAt,
        created_at: new Date().toISOString(),
      };
      state.invitations.push(invite);
      return invite.id;
    },
    findPendingInvitations: async (tenantId: number, organizationId: number) => {
      return state.invitations.filter(
        (invite) =>
          invite.tenant_id === tenantId &&
          invite.organization_id === organizationId &&
          invite.status === "PENDING",
      );
    },
    findInvitationByToken: async (token: string) => {
      return state.invitations.find((invite) => invite.token === token) ?? null;
    },
    markInvitationAccepted: async (invitationId: number, acceptedByUserId: number) => {
      const invite = state.invitations.find((item) => item.id === invitationId);
      if (!invite || invite.status !== "PENDING") return false;
      invite.status = "ACCEPTED";
      invite.accepted = 1;
      invite.accepted_by = acceptedByUserId;
      return true;
    },
    markInvitationRejected: async (invitationId: number) => {
      const invite = state.invitations.find((item) => item.id === invitationId);
      if (!invite || invite.status !== "PENDING") return false;
      invite.status = "REJECTED";
      return true;
    },
    revokeInvitation: async (invitationId: number) => {
      const invite = state.invitations.find((item) => item.id === invitationId);
      if (!invite || invite.status !== "PENDING") return false;
      invite.status = "REVOKED";
      return true;
    },
    linkTenant: async (tenantId: number, organizationId: number, userId: number, role: string) => {
      state.memberships.push({ tenantId, organizationId, userId, role });
    },
  } as any;

  let invitationEmailsSent = 0;
  const service = new OrganizationService(
    repo,
    {} as never,
    { sendInvitationEmail: async (): Promise<void> => { invitationEmailsSent += 1; } } as never,
  );

    // 1. Owner creates the first invitation
    const createResult1 = await service.createInvitation(1, 10, "user_B@test.com", "viewer", 42);
    expect(createResult1.id).toBe(1);
    expect(createResult1.token).toBeDefined();

    await expect(
      service.createInvitation(1, 10, " USER_B@test.com ", "external_auditor", 99),
    ).rejects.toThrow("already a pending invitation");
    expect(state.invitations).toHaveLength(1);
    expect(invitationEmailsSent).toBe(1);

    const pending1 = await service.listPendingInvitations(1, 10);
    expect(pending1).toHaveLength(1);
    expect(pending1[0].status).toBe("PENDING");
    expect(pending1[0].email).toBe("user_b@test.com");

    // 2. Invited user rejects the invitation
    const rejected = await service.rejectInvitation(createResult1.token, "user_B@test.com");
    expect(rejected).toBe(true);
    expect(state.invitations[0].status).toBe("REJECTED");

    const pendingAfterReject = await service.listPendingInvitations(1, 10);
    expect(pendingAfterReject).toHaveLength(0);

    // 3. Owner creates a second invitation and revokes it
    const createResult2 = await service.createInvitation(1, 10, "user_B@test.com", "viewer", 42);
    expect(createResult2.id).toBe(2);
    const revoked = await service.revokeInvitationByToken(createResult2.token, 1, 10);
    expect(revoked).toBe(true);
    expect(state.invitations[1].status).toBe("REVOKED");

    const pendingAfterRevoke = await service.listPendingInvitations(1, 10);
    expect(pendingAfterRevoke).toHaveLength(0);

    // 4. Owner creates a third invitation and user accepts it
    const createResult3 = await service.createInvitation(1, 10, "user_B@test.com", "viewer", 42);
    expect(createResult3.id).toBe(3);
    const accepted = await service.acceptInvitation(createResult3.token, 77, "user_B@test.com");
    expect(accepted).toBe(true);
    expect(state.invitations[2].status).toBe("ACCEPTED");
    expect(state.memberships).toContainEqual({ tenantId: 1, organizationId: 10, userId: 77, role: "viewer" });

    const pendingAfterAccept = await service.listPendingInvitations(1, 10);
    expect(pendingAfterAccept).toHaveLength(0);
});
