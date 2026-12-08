import { expect, test } from "bun:test";
import { OrganizationController } from "../../src/organizations/controller";
import { PostgresOrganizationRepository } from "../../src/organizations/repository";
import { OrganizationService } from "../../src/organizations/service";
import { createOrganizationRouter } from "../../src/organizations/routes";

test("self-host organization contract excludes invitation APIs", (): void => {
  const controllerMethods = Object.getOwnPropertyNames(OrganizationController.prototype);
  const serviceMethods = Object.getOwnPropertyNames(OrganizationService.prototype);
  const repositoryMethods = Object.getOwnPropertyNames(PostgresOrganizationRepository.prototype);
  const routes = createOrganizationRouter().getRoutes();

  expect(routes.has("POST:/api/org/invite")).toBe(false);
  expect(routes.has("GET:/api/org/invite/list")).toBe(false);
  expect(routes.has("POST:/api/org/invite/revoke")).toBe(false);
  expect(routes.has("GET:/api/org/invite/accept")).toBe(false);
  expect(routes.has("POST:/api/org/invite/reject")).toBe(false);

  expect(controllerMethods).not.toContain("inviteMember");
  expect(controllerMethods).not.toContain("listInvites");
  expect(controllerMethods).not.toContain("revokeInvite");
  expect(controllerMethods).not.toContain("acceptInvite");
  expect(controllerMethods).not.toContain("rejectInvite");

  expect(serviceMethods).not.toContain("createInvitation");
  expect(serviceMethods).not.toContain("listPendingInvitations");
  expect(serviceMethods).not.toContain("revokeInvitationByToken");
  expect(serviceMethods).not.toContain("acceptInvitation");
  expect(serviceMethods).not.toContain("rejectInvitation");

  expect(repositoryMethods).not.toContain("createInvitation");
  expect(repositoryMethods).not.toContain("findInvitationByToken");
  expect(repositoryMethods).not.toContain("findPendingInvitations");
  expect(repositoryMethods).not.toContain("markInvitationAccepted");
  expect(repositoryMethods).not.toContain("markInvitationRejected");
  expect(repositoryMethods).not.toContain("revokeInvitation");
  expect(repositoryMethods).not.toContain("linkTenant");
});
