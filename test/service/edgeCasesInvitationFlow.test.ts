import { expect, test } from "bun:test";
import { OrganizationController } from "../../src/organizations/controller";
import { createOrganizationRouter } from "../../src/organizations/routes";
import { OrganizationService } from "../../src/organizations/service";
import { PostgresOrganizationRepository } from "../../src/organizations/repository";

test("legacy invitation handlers are no longer exposed", (): void => {
  const controllerMethods = Object.getOwnPropertyNames(OrganizationController.prototype);
  const serviceMethods = Object.getOwnPropertyNames(OrganizationService.prototype);
  const repositoryMethods = Object.getOwnPropertyNames(PostgresOrganizationRepository.prototype);

  expect(controllerMethods).not.toContain("inviteMember");
  expect(controllerMethods).not.toContain("acceptInvite");
  expect(controllerMethods).not.toContain("rejectInvite");
  expect(controllerMethods).not.toContain("listInvites");
  expect(controllerMethods).not.toContain("revokeInvite");

  expect(serviceMethods).not.toContain("createInvitation");
  expect(serviceMethods).not.toContain("acceptInvitation");
  expect(serviceMethods).not.toContain("rejectInvitation");

  expect(repositoryMethods).not.toContain("createInvitation");
  expect(repositoryMethods).not.toContain("findInvitationByToken");
});

test("legacy invitation HTTP routes resolve as missing", async (): Promise<void> => {
  const router = createOrganizationRouter();
  const paths = [
    ["POST", "/api/org/invite"],
    ["GET", "/api/org/invite/list"],
    ["POST", "/api/org/invite/revoke"],
    ["GET", "/api/org/invite/accept"],
    ["POST", "/api/org/invite/reject"],
  ] as const;

  for (const [method, path] of paths) {
    const response = await router.resolve(new Request(`http://localhost${path}`, { method }));
    expect(response.status).toBe(404);
  }
});
