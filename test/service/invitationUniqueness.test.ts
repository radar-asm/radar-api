import { expect, test } from "bun:test";
import { PostgresOrganizationRepository } from "../../src/organizations/repository";

test("legacy pending invitation uniqueness operation is no longer available", (): void => {
  const repositoryMethods = Object.getOwnPropertyNames(PostgresOrganizationRepository.prototype);
  expect(repositoryMethods).not.toContain("createInvitation");
});
