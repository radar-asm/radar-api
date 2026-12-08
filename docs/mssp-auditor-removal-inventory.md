# `mssp_auditor` tenant type: removal inventory

This PR establishes the pre-migration HTTP contract. It does not remove `mssp_auditor` or change runtime behavior. Migration is blocked until the baseline passes in CI and authorization findings are reviewed. Requests verify endpoint access only; no scan is launched.

## Domain inventory

### Database schema and migrations

- `infra/schema.ts`: the `tenants.tenant_type` CHECK accepts `company_internal` and `mssp_auditor`.
- `infra/migration.ts`: tenant-type changes require an explicit data/schema migration.
- `infra/seed.ts`: MSSP tenant/auditor fixtures are test dependencies; preserve until their behavior is understood.

### Types, auth and validation

- `src/types.ts`: `TenantType`, `TenantRow`, `UserRow`, `UserSessionPayload`, and `AuthContext` include tenant type.
- `src/users/controller.ts` and `src/users/service.ts`: signup accepts legacy type input, while the service uses the self-host `company_internal` tenant.
- `src/users/repository.ts` and `src/tenants/repository.ts`: parse and validate tenant type.
- `middlewares/permision.ts`: JWT tenant type enters request context; the router checks active account and non-banned application membership.
- `middlewares/orgrole.ts`: tenant-type gates and organization membership/role authorization.
- `src/tenants/repository.ts:getUserOrganizations`: MSSP query scopes by user across tenant rows; company query also scopes by tenant ID.

## HTTP endpoint scope

All routes below are exercised by the integration baseline for each fixture unless noted. Each request carries the fixture user's JWT and uses that user's organization membership. The scan endpoint is tested only with an invalid body, and the test asserts that no scan row is created.

### Tenant-type gated routes

- `GET /api/org/token?domain=...`: MSSP-only by intended contract; probes tenant gate and domain lookup.
- `POST /api/org/validation`: company-internal-only by intended contract; sends invalid domain/body and does not claim ownership.

### Shared organization routes

- `POST /api/org`: authenticated domain validation/lookup; invalid body.
- `GET /api/org/members?orgId=...`: owner-only access; active non-owner roles should be denied.
- `POST /api/org/member/add`: owner-only access; invalid payload, no member insertion.
- `POST /api/org/member/update`: owner-only access; invalid payload, no role mutation.
- `GET /api/org/cve-inventory?orgId=...`: owner, external auditor and viewer read policy; invalid query.

### Shared user and scan-data routes

- `GET /api/user` and `GET /api/my-organizations`: authenticated account and tenant-membership responses.
- `GET /api/events`: access check only; the SSE body is cancelled after headers.
- `POST /api/scan`: invalid body only; assert no scan row is inserted.
- `GET /api/scan/current-active` and `GET /api/scan/last`: empty-state response contracts.
- `GET /api/scans/my-organizations`: latest-completed-scan organization query.
- `GET /api/scan/host`, `/api/scan/ips`, and `/api/scan/ip/hosts`: missing-input validation.
- `GET /api/scan/report`: missing scan ID; no PDF generation.
- `GET /api/scan?scanId=...`: nonexistent scan and tenant/user access boundary; no scan execution.

### Shared delta routes

- `GET /api/delta/historic`: missing/invalid domain query; premium route.
- `POST /api/delta`: invalid query payload; read-only data request.

### Out-of-matrix route

- `POST /api/webhook`: uses HMAC service authentication, not user tenant/role auth. Excluded from the eight-user matrix; request without signature confirms its separate 401 contract.
- Signup and login are public authentication routes and are excluded from the authenticated role matrix.

## Test matrix

Eight isolated fixtures: `mssp_auditor` and `company_internal`, each with one `internal_owner`, `external_auditor`, `viewer`, and `banned` user. Every endpoint is requested individually for each fixture. Assertions cover exact status, relevant response shape, and state changes. `banned` must not receive application access.

## Findings observed before migration

- `GET /api/org/token` has an inverted `requireTenantType` result check in `src/organizations/routes.ts`: the allowed MSSP tenant is rejected with 401, while an active company-internal tenant continues into the controller and can receive 200. This contradicts the route's intended tenant policy and is a legitimate-user authorization defect. Runtime correction is outside this baseline PR; migration must remain paused until this finding is addressed and re-tested.
- `GET /api/scan/current-active` returns `{ success: true, data: null }` when no scan is active.
- `GET /api/scan/last` returns JSON `null` when no scan exists.
- Remaining endpoint status matrix and database deltas: pending final CI run.

## CI evidence ledger

- Baseline head commit: pending final CI.
- Test and lint/format results: pending final CI.
- Per-endpoint status/body matrix: pending final CI.
- State deltas: pending final CI.
- Migration decision: blocked by the tenant-gate defect above; do not remove `mssp_auditor` until reviewed and resolved.

## Required migration sequence

1. Complete and review the persisted HTTP contract baseline.
2. Correct or explicitly resolve legitimate-user authorization defects before migration.
3. Add a compatibility patch while the schema still accepts the legacy tenant type.
4. Define the data migration for existing MSSP tenant rows before removing SQL CHECK support.
5. Remove the tenant type from TypeScript and boundary validation only after compatibility and migration are verified.
6. Remove legacy route gates, branches, and fixtures only after baseline, compatibility, and data migration pass.

## Explicitly protected

- Organization/workspace membership and tenant isolation.
- `internal_owner`, `external_auditor`, `viewer`, and `banned` membership semantics.
- Self-host ownership claim and additional workspace flow.
- No scan execution in this baseline.
- No runtime changes or deletion of `mssp_auditor` in this PR.
- Invitation and demo removals are separate changes.