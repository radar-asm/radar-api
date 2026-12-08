# `mssp_auditor` tenant type: removal inventory

This PR establishes the pre-migration HTTP contract.
It does not remove `mssp_auditor` or change runtime behavior.
Migration is blocked until CI passes and findings are reviewed.
Requests verify access only; no scan is launched.

## Domain inventory

### Database schema and migrations

- `infra/schema.ts`: tenant type CHECK accepts both legacy types.
- `infra/migration.ts`: tenant changes require explicit data migration.
- `infra/seed.ts`: MSSP fixtures remain until behavior is understood.

### Types, auth and validation

- `src/types.ts`: tenant type appears in user, tenant and auth types.
- Signup accepts legacy type input; service uses `company_internal`.
- User and tenant repositories parse and validate tenant type.
- `middlewares/permision.ts`: JWT tenant type enters request context.
- Router checks active account and non-banned app membership.
- `middlewares/orgrole.ts`: tenant gates and organization-role checks.
- `getUserOrganizations`: MSSP scopes by user across tenants.
- Company query additionally scopes membership by tenant ID.

## HTTP endpoint scope

All endpoints below run for each fixture with its own JWT.
Requests use seeded organization membership for the tested role.
The scan POST uses invalid input and asserts no scan row is created.

### Tenant-type gated routes

- `GET /api/org/token?domain=...`: intended MSSP-only route.
- `POST /api/org/validation`: intended company-internal-only route.
- Both are tested with invalid/missing domain inputs.
- Validation does not claim ownership or alter membership.

### Shared organization routes

- `POST /api/org`: invalid body/domain; no membership mutation.
- `GET /api/org/members?orgId=...`: owner-only membership read.
- `POST /api/org/member/add`: owner-only; invalid body.
- `POST /api/org/member/update`: owner-only; invalid body.
- `GET /api/org/cve-inventory?orgId=...`: active-role read policy.

### Shared user and scan-data routes

- `GET /api/user`: authenticated user response.
- `GET /api/my-organizations`: tenant membership query.
- `GET /api/events`: access only; cancel SSE stream after headers.
- `POST /api/scan`: invalid body; verify no scan is inserted.
- `GET /api/scan/current-active`: empty active-scan response.
- `GET /api/scan/last`: empty latest-scan response.
- `GET /api/scans/my-organizations`: completed-scan org query.
- `GET /api/scan/host`: missing scan ID validation.
- `GET /api/scan/ips`: missing scan ID validation.
- `GET /api/scan/ip/hosts`: missing scan ID/IP validation.
- `GET /api/scan/report`: missing ID; no PDF generation.
- `GET /api/scan?scanId=...`: nonexistent scan/access boundary.

### Shared delta routes

- `GET /api/delta/historic`: missing/invalid domain; premium route.
- `POST /api/delta`: invalid query; read-only data request.

### Excluded from the role matrix

- `POST /api/webhook`: HMAC service authentication, not user roles.
- Signup and login are public authentication routes.

## Test matrix

Eight isolated users cover both tenant types and all four roles:
`internal_owner`, `external_auditor`, `viewer`, and `banned`.
Every endpoint is requested separately for each fixture.
Assertions cover exact status, response contract and state changes.
Banned users must not receive application access.

## Empirical HTTP baseline (CI)

CI run 541 passed at commit `bb605130fc040feb45d669b292e297da81a6403f`.
The run executed 227 tests across 47 files: 227 passed, 0 failed.
ESLint and Prettier checks passed.

All status results below were asserted by the eight-fixture matrix.
Unless noted, the same result applied to both tenant types.

### Tenant-type routes

- `GET /api/org/token`: active MSSP roles 401; active company roles 200;
  banned users 401. This is the observed inverted-gate defect.
- `POST /api/org/validation`: active MSSP roles 403; active company roles 400;
  banned users 401. The company response is invalid-input validation.

### Shared organization routes

- `POST /api/org` with empty body: active roles 404; banned users 401.
- `GET /api/org/members`: owner 200; external auditor/viewer 403;
  banned users 401.
- `POST /api/org/member/add` with valid orgId and otherwise invalid body:
  owner 400; external auditor/viewer 403; banned 401.
- `POST /api/org/member/update` with valid orgId and otherwise invalid body:
  owner 400; external auditor/viewer 403; banned 401.
- `GET /api/org/cve-inventory` with invalid pagination: owner, external
  auditor and viewer 400; banned users 401.

### Shared user, scan-data and delta routes

- `GET /api/user`, `/api/my-organizations`, `/api/events`,
  `/api/scan/current-active`, `/api/scan/last`, and
  `/api/scans/my-organizations`: active roles 200; banned 401.
- `POST /api/scan` with invalid body: active roles 400; banned 401.
- `/api/scan/host`, `/api/scan/ips`, `/api/scan/ip/hosts`, and
  `/api/scan/report` with required inputs omitted: active roles 400;
  banned users 401.
- `GET /api/scan?scanId=2147483000`: active roles 404; banned 401.
- `GET /api/delta/historic` without domain and `POST /api/delta` with
  invalid body: active roles 400; banned users 401.

### Response and state observations

- `/api/scan/current-active` returns `{ success: true, data: null }`.
- `/api/scan/last` returns JSON `null` when no scan exists.
- The invalid `POST /api/scan` inserted zero scan rows for every fixture.
- Requests were given fixture-specific `X-Forwarded-For` values to avoid
  shared-IP rate-limit interference in this authorization matrix.
- The endpoint tests cancel the SSE body after the access response.
- The suite does not start a scan or generate a PDF.

### Authorization defect — migration blocked

- The `GET /api/org/token` tenant-gate result check is inverted.
- Active MSSP users are rejected with 401 by their intended route.
- Active company-internal users pass the gate and receive 200.
- This is a legitimate-user authorization defect, not a test-fixture issue.
- Runtime correction was intentionally excluded from this baseline PR.
- Do not migrate or delete `mssp_auditor` until this is corrected and
  the endpoint is re-tested against both tenant types.

## CI evidence ledger

- Baseline run: GitHub Actions run 541, success.
- Test result: 227 passed, 0 failed (47 files).
- Lint and format: success.
- HTTP matrix: all endpoint status assertions passed.
- State delta: invalid scan request created no scan rows.
- Migration decision: blocked by the tenant-gate authorization defect.


## Required migration sequence

1. Complete and review the HTTP contract baseline.
2. Resolve legitimate-user authorization defects before migration.
3. Add compatibility behavior while the old type remains in the schema.
4. Define migration of existing MSSP tenant rows before SQL CHECK removal.
5. Remove the type from TS and boundary validation after compatibility passes.
6. Remove old gates, branches and fixtures only after migration verifies.

## Explicitly protected

- Organization/workspace membership and tenant isolation.
- All four organization roles and their authorization semantics.
- Self-host ownership claim and additional workspace flow.
- No scan execution or runtime change in this baseline.
- Invitation and demo removals remain separate PRs.
