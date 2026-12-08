# Demo-mode removal scope and coupling review

This inventory is based on the `dev` branch before the demo-removal implementation. The demo
feature is not a business capability of the self-hosted scanner; it is an authentication and routing
mode that grants public guest sessions read-only access.

## Demo-only behavior identified

- `src/auth.ts`: guest-session expiration constant and `DEMO_GUEST_SESSION_SECONDS` configuration.
  No guest-token issuer was found in the current API source.
- `middlewares/permision.ts`: validates the legacy `sessionKind: "guest"` and `readOnly` JWT claims
  and exposes the read-only flag in the authenticated context.
- `src/types.ts`: `AuthContext.readOnly` and the unused `ValidateOwnershipParams.demoBypass` field.
- `src/composition/router.ts`: guest/read-only route policy, denial response, and
  `READ_ONLY_SAFE` route option.
- `src/users/routes.ts`, `src/scanner/routes.ts`, `src/delta/routes.ts`, and
  `src/organizations/routes.ts`: read-only-safe route annotations.
- `infra/migration.ts`: creates the `tenants.is_demo` column and its single-demo index.
- `src/tenants/repository.ts`: excludes demo tenants when resolving the self-host tenant.

## Coupling review

- Removing the guest claim does not change normal session JWT validation, tenant membership,
  owner/viewer authorization, premium checks, or scan access. Those remain the actual access model.
- Removing `READ_ONLY_SAFE` annotations does not change endpoint handlers. It removes a special
  guest-session policy that no longer has a caller.
- `tenants.is_demo` is referenced by the self-host tenant lookup. That query must be updated in the
  same change before the column is dropped from existing installations.
- `ValidateOwnershipParams.demoBypass` has no active caller in the inspected organization service
  or repository. It is a stale type field, not part of ownership validation.
- `src/seed.ts` contains an MSSP tenant and a user named `auditor-guest@mssp.com`. This is an
  MSSP test fixture, not a public guest/demo session. It is excluded from this PR because
  `mssp_auditor` has a separate inventory and removal plan.

## Migration approach

1. Add a contract test that rejects legacy guest-token claims and verifies the router no longer has
   read-only guest policy.
2. Remove demo-only auth, router, and route annotations while preserving normal authorization.
3. Remove the self-host query's `is_demo` filter.
4. Drop the legacy `is_demo` index and column in the database migration.
5. Run the full CI suite and verify that legacy demo behavior is unavailable.

No invitation, MSSP tenant type, ownership claim, workspace membership, or scan business logic is
included in this scope.
