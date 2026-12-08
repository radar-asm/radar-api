# `mssp_auditor` tenant type: removal inventory

This branch establishes the pre-migration contract. It must not remove `mssp_auditor` or alter
runtime behavior. Migration is blocked until the HTTP baseline runs in CI and its evidence is
reviewed. Requests must verify endpoint access only; no scan is launched.

## Domain inventory

### Database schema and migrations
- `infra/schema.ts`: `tenants.tenant_type` CHECK currently accepts `company_internal` and
  `mssp_auditor`.
- `infra/migration.ts`: tenant-type changes require an explicit data/schema migration.
- `infra/seed.ts`: MSSP tenant/auditor fixtures are test dependencies; preserve until baseline
  explains their behavior.

### Types, auth and validation
- `src/types.ts`: `TenantType`, `TenantRow`, `UserRow`, `UserSessionPayload`, and
  `AuthContext` include tenant type.
- `src/users/controller.ts` / `src/users/service.ts`: signup accepts legacy type input, while
  service uses the self-host `company_internal` tenant.
- `src/users/repository.ts`, `src/tenants/repository.ts`: parse/validate tenant type.
- `middlewares/permision.ts`: JWT tenant type becomes request context; router independently
  checks active account and requires at least one non-banned application membership.
- `middlewares/orgrole.ts`: tenant-type gates and organization membership/role authorization.
- `src/tenants/repository.ts:getUserOrganizations`: tenant-type-dependent membership query;
  MSSP mode scopes by user across tenant rows, company mode additionally scopes by tenant ID.

### Endpoint scope — captured before test execution

The route inventory below is the HTTP surface to exercise. Status expectations are derived from
current route/middleware source and are **not yet empirical** until CI records each response.
For each fixture user, requests use its own token and a seeded membership with the matching role.
No request may invoke a real scan.

| Method / endpoint | Tenant-type dependency | Organization role / observable check | Coverage intent |
|---|---|---|---|
| GET `/api/org/token?domain=baseline.invalid` | MSSP-only (403 for company) | No org-role middleware; domain lookup may return 404 | Probe tenant gate + missing domain result |
| POST `/api/org/validation` | Company-only (403 for MSSP) | Router allows viewer through app gate; controller validates body/ownership | Invalid body/domain and tenant gate; do not perform ownership claim |
| POST `/api/org` | Shared | Authenticated; controller domain validation/lookup | Invalid/missing domain, no membership mutation |
| GET `/api/org/members?orgId=...` | Shared | `internal_owner` only | Owner access; other roles denied; invalid/missing orgId |
| POST `/api/org/member/add` | Shared | `internal_owner` only | Invalid payload only; no member insertion |
| POST `/api/org/member/update` | Shared | `internal_owner` only | Invalid payload only; no role mutation |
| GET `/api/org/cve-inventory?orgId=...` | Shared | `internal_owner`, `external_auditor`, `viewer`; banned/no membership denied | Role gate, invalid query and empty inventory response |
| GET `/api/user` | Shared | Authenticated application membership | Auth + user response |
| GET `/api/my-organizations` | Shared; tenant type changes repository scope | Authenticated application membership | Compare tenant-specific membership result and schema |
| GET `/api/events` | Shared | Application access gate | Request access only; abort stream after headers |
| POST `/api/scan` | Shared | Application access gate | Invalid request body only; assert 400 and no scan row created |
| GET `/api/scan/current-active` | Shared | Application access gate | Empty-state response |
| GET `/api/scan/last` | Shared | Application access gate | Empty-state response + invalid query |
| GET `/api/scans/my-organizations` | Shared | Application access gate | Completed-scan organization query; empty result |
| GET `/api/scan/host` | Shared | Application access gate | Missing scanId validation; no scan action |
| GET `/api/scan/ips` | Shared | Application access gate | Missing scanId validation |
| GET `/api/scan/ip/hosts` | Shared | Application access gate | Missing scanId/IP validation |
| GET `/api/scan/report` | Shared; controller receives tenant type | Application access gate; tenant-scoped scan access | Invalid/missing scanId; no PDF generation |
| GET `/api/scan?scanId=...` | Shared | Application access gate + tenant/user scan authorization | Nonexistent scan returns not-found; no scan execution |
| GET `/api/delta/historic` | Shared | Application access gate + premium plan | Invalid/empty historic query behavior |
| POST `/api/delta` | Shared | Application access gate + premium plan | Invalid query payload; read-only endpoint |
| POST `/api/webhook` | Not tenant-type-authenticated; signature contract | HMAC authentication | Excluded from role matrix; separately returns unauthorized without signature |

Public signup/login are intentionally excluded from the authenticated eight-user role matrix. Webhook is
excluded because it uses service signature authentication rather than user tenant/role authorization.

### Matrix required in HTTP baseline
Eight isolated users: `mssp_auditor` × (`internal_owner`, `external_auditor`, `viewer`, `banned`)
and `company_internal` × the same roles. Each has a separate tenant, org membership and valid
session. For every endpoint above, record status, JSON/body contract where applicable, and any
database/store delta. Expected allowed active roles are evaluated endpoint-specifically; `banned`
must not gain application access. Do not treat a 401/403/404 as a test setup success without
asserting the exact status and response contract.

### Evidence ledger (fill from CI; do not infer)
- Baseline test run / commit: pending.
- Per-endpoint status and response evidence: pending.
- Database/store state deltas: pending.
- Company-internal legitimate-user regression findings: pending.
- Migration decision: blocked until CI evidence is reviewed.

## Required migration sequence
1. Run the persisted HTTP contract baseline and trace JWT/session, membership, tenant query scope,
   route gates, and scan-resource access.
2. Update the evidence ledger from actual CI responses. Any legitimate company-internal regression
   blocks migration and must be reported.
3. Add a compatibility patch while the schema still accepts the old tenant type.
4. Define data migration for existing MSSP tenant rows before removing SQL CHECK support.
5. Remove the tenant type from TypeScript/boundary validation only after compatibility and migration
   are verified.
6. Remove legacy route gates, branches and fixtures only after baseline and migration pass.

## Explicitly protected
- Organization/workspace membership and tenant isolation.
- `internal_owner`, `external_auditor`, `viewer`, and `banned` membership semantics.
- Self-host ownership claim and additional workspace flow.
- No scan execution in this baseline.
- No runtime changes or deletion of `mssp_auditor` in this PR.
- Invitation and demo removals are separate changes.
