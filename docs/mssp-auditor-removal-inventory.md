# `mssp_auditor` tenant type: removal inventory

This PR documents the current scope only. It does not remove `mssp_auditor` or change runtime
behavior. A later implementation must first add a contract test that creates an
`mssp_auditor` tenant/user and traces the actual request and authorization paths.

## Domain inventory

### Database schema and migrations

- `infra/schema.ts`: `tenants.tenant_type` has a CHECK constraint allowing
  `company_internal` and `mssp_auditor`.
- `infra/migration.ts`: tenant-type schema changes must be handled through the migrator.
- `infra/seed.ts`: creates MSSP tenants and auditor fixtures. These are test/seed dependencies,
  not production onboarding. They must be updated only after the fixture contract is understood.

### Shared types and validation

- `src/types.ts`: `TenantType` union; `TenantRow`, `UserRow`, `UserSessionPayload`, and
  `AuthContext` carry tenant type.
- `src/users/controller.ts`: signup request accepts tenant-type input.
- `src/users/service.ts`: registration currently ignores the supplied type and creates/uses the
  self-hosted `company_internal` tenant.
- `src/users/repository.ts` and `src/tenants/repository.ts`: validate and parse tenant type values.
- `middlewares/orgrole.ts`: `requireTenantType` enforces tenant-type-specific routes.

### Organization and onboarding behavior

- `src/organizations/routes.ts`: `GET /api/org/token` is gated to `mssp_auditor`;
  `POST /api/org/validation` is gated to `company_internal`.
- `src/organizations/controller.ts` and `src/organizations/service.ts`: organization lookup,
  token-related legacy behavior, and ownership validation need to be traced with an MSSP fixture.
- The first self-host ownership claim and creation of additional workspaces are business behavior
  that must remain available after tenant-type removal.

### Organization membership and scan authorization

- `src/tenants/repository.ts`: `getUserOrganizations` has a tenant-type-dependent query branch.
  The MSSP branch can look across tenants; the self-host branch scopes membership to the user's
  tenant.
- Scanner access uses organization membership and granted roles. `external_auditor` is a
  membership role, distinct from the `mssp_auditor` tenant type.
- `tenant_organizations`, workspace membership, `internal_owner`, `viewer`, and
  `external_auditor` must not be removed merely because the tenant type is removed.

## Required implementation sequence

1. Add an integration/contract test with a persisted `mssp_auditor` tenant and user. Trace signup,
   JWT/session claims, organization queries, route gates, scan access, and repository query scope.
2. Inventory the observed paths and update this document with test evidence.
3. Apply a compatibility patch that makes self-host behavior explicit while the schema still accepts
   the legacy tenant type. Verify that existing `company_internal` users continue to work.
4. Remove `mssp_auditor` from the SQL CHECK constraint and migrate existing tenant rows to the
   supported self-host type. Do not remove the schema reference before this data migration is defined.
5. Remove the type from the TypeScript interface/union and strengthen boundary validation with Zod.
6. Remove remaining `mssp_auditor` branches, route gates, seed fixtures, and tests only after the
   compatibility patch and schema migration are verified.

## Explicitly out of scope

- Removing organization/workspace membership.
- Removing the `external_auditor` organization role.
- Changing ownership-claim behavior in the same patch.
- Deleting tenant isolation or `tenant_id` from queries.
- Removing invitation routes or demo mode; those are separate PRs.
