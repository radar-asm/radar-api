# ADR-0001: Adopt a Single-Tenant Self-Hosted Deployment Model

- **Status:** Accepted — current implementation baseline
- **Date:** 2026-12-08
- **Scope:** Entire Radar project
- **Repositories:** radar, radar-api, radar-user-platform, radar-worker

> This ADR documents the current architectural direction and implementation.
> Some historical rationales have been reconstructed from existing code and
> pull requests. Inferred rationales are explicitly identified and must not be
> treated as independently confirmed product requirements.

## 1. Context

Radar originally contained functionality associated with a multi-tenant,
MSSP-oriented product model.

That model introduced complexity that is not required by the current product
direction.

Radar is now intended to be an open-source, self-hosted Attack Surface
Management and reconnaissance platform.

The installation is operated by the organization deploying it. Its users,
organizations, scans, assets, and authorization rules belong to that
installation.

The product is not currently intended to operate as a centralized SaaS
platform managing unrelated customer tenants.

The implementation therefore removes SaaS/MSSP-specific runtime behavior
while preserving the data ownership, membership, authorization, and
operational mechanisms required by a self-hosted installation.

## 2. Core architectural decision

Radar follows a single-tenant-per-installation model.

A running self-hosted installation has one logical tenant representing the
installation and the organization operating it.

Multiple user accounts may belong to that tenant.

The tenant remains an important technical boundary for:

- User ownership.
- Organization membership.
- Scan ownership.
- Data isolation.
- Authorization.
- User sessions.
- Auditability.

**Single-tenant does not mean single-user.**

The tenant model must not be removed merely because Radar no longer supports
MSSP tenant behavior.

The intended model is:

```text
Radar Installation
    |
    +-- Tenant (installation boundary)
            |
            +-- Users
            |
            +-- Organizations
            |       |
            |       +-- Domains and assets
            |       +-- Scans
            |       +-- Findings
            |
            +-- User memberships
                    |
                    +-- internal_owner
                    +-- viewer
                    +-- external_auditor
                    +-- banned
```

An organization represents an asset/domain scope. A tenant represents the
self-hosted installation boundary. They are not interchangeable concepts.

## 3. Tenant model and MSSP removal

### Decision

The only supported tenant type in the application runtime is:

`company_internal`

The `mssp_auditor` tenant type is no longer an active product capability.

The backend must not introduce new MSSP-specific runtime branches.

Existing tenant records using `mssp_auditor` are normalized to
`company_internal` by the database migration.

### Why tenant-related fields remain

The `tenant_id` relationship is retained because it provides the installation
boundary used by users, organizations, scans, and membership authorization.

Removing the MSSP model does not make tenant ownership or data isolation
unnecessary.

The following legacy compatibility elements are intentionally retained for
now:

- `tenants.tenant_type`.
- The PostgreSQL CHECK constraint that still accepts `mssp_auditor`.
- Legacy database compatibility for existing installations.
- The `tenant_type` field in signed session JWTs.

The `tenant_type` claim is retained because the frontend's
`SessionClaimsSchema` requires it.

The claim is not an authorization input in the backend. The backend derives
authorization from the authenticated user, tenant, account status, and
organization memberships.

The runtime value is `company_internal`.

**Important:** preserving `tenant_type` in the JWT does not restore MSSP
support.

### Migration boundary

The current migration converts legacy tenant types but does not consolidate
all historical tenant records into a single database row.

The intended product model is one tenant per installation. The existing
database schema and historical data do not yet enforce that invariant
universally.

Do not assume that changing the TypeScript union alone is sufficient to
remove every legacy tenant concern.

## 4. Tenant creation and registration

### Decision

Registration creates or reuses the installation's self-hosted tenant.

The backend uses `getOrCreateSelfHostedTenant()`.

The current implementation:

1. Reuses the first existing tenant when one exists.
2. Sets its tenant type to `company_internal`.
3. Sets its plan tier to `premium`.
4. Creates a new tenant when none exists.
5. Creates the new user under that tenant.
6. Finds an existing organization associated with the tenant or creates one
   using the registration email domain.
7. Adds the new user to that organization as `viewer`.

The tenant is shared by users registered in the same installation.

### Why the tenant is reused

Creating a new tenant for every signup would reintroduce the customer-level
multi-tenant model that this architecture is removing.

The installation, not an individual signup, is the tenant boundary.

### Important limitation

`getOrCreateSelfHostedTenant()` currently selects the first existing tenant.
It does not merge historical tenant rows or repair all old user relationships.

Do not implement arbitrary tenant consolidation as part of an unrelated
authentication or registration change.

A future change to enforce the single-tenant invariant at the database level
must include an explicit migration and data-preservation plan.

## 5. User account status and email verification

### Decision

New self-hosted users are created with:

`status = active`

The normal signup flow does not require email verification.

The application does not currently depend on outbound email delivery to
activate accounts.

### Rationale

The email verification workflow and outbound email delivery were removed
from the self-hosted product.

A user should be able to register and authenticate without requiring an
external email provider, API key, SMTP configuration, or verification link.

The backend login flow requires an active account. Therefore, newly
registered users must be active if signup is expected to lead directly to
login.

### Retained account states

The following states remain part of the user model:

- `active`: account can authenticate and access the application subject to
  organization membership permissions.
- `unverified`: legacy or compatibility state. New self-hosted signup does
  not produce it.
- `suspended`: account-level access restriction.

The existence of `unverified` does not imply that email verification should
be reintroduced.

The existence of `suspended` is not redundant: account suspension and
organization membership restrictions are different authorization concerns.

### Important distinction

Account status and organization membership role are separate dimensions.

An active account can still have a `banned` membership in an organization.

A user can also be suspended regardless of their organization role.

## 6. Plan tier and Premium entitlement

### Decision

New self-hosted installations use:

`plan_tier = premium`

The tenant creation/reuse path explicitly sets the plan tier to premium.

### Why Premium is used

The current API still uses plan-tier authorization.

For example, historical and custom delta endpoints require Premium access.

Self-hosted users should have access to the application's available
capabilities without depending on a hosted SaaS subscription or a payment
provider.

Assigning Premium to the self-hosted tenant prevents SaaS plan restrictions
from unintentionally disabling features in a self-hosted installation.

**Premium in self-hosted mode is an entitlement setting. It is not proof of a
paid subscription.**

### Why `free` and Stripe-related fields remain

The following elements remain in the data model:

- `PlanTier = free | premium`.
- `tenants.plan_tier`.
- `tenants.stripe_customer_id`.
- Premium route checks.

They are retained because the current authorization and data contracts still
use plan tiers, and because removing these fields would require a separate
compatibility and migration decision.

There is currently no active Stripe-based subscription workflow in the
self-hosted API implementation inspected for this ADR.

Do not interpret `stripe_customer_id` as evidence that billing is active.

Do not remove Premium authorization checks merely because the default
self-hosted tenant is Premium.

A future commercial or hosted deployment model must introduce an explicit
decision about entitlement management rather than silently changing the
self-hosted behavior.

## 7. User roles versus organization membership roles

### Decision

Radar keeps account-level roles and organization-level membership roles
separate.

Account-level roles:

- `user`
- `platform_admin`
- `support`

Organization membership roles:

- `internal_owner`
- `external_auditor`
- `viewer`
- `banned`

These roles are not interchangeable.

The account role identifies the user's application-level identity.

The membership role controls the user's access within an organization.

### Why membership roles remain

Self-hosted installations may have multiple users with different
responsibilities.

Removing MSSP tenant behavior does not remove the need for least-privilege
access within an organization.

The roles are used by backend authorization and must not be deleted as an
automatic consequence of removing the MSSP tenant type.

### `internal_owner`

`internal_owner` is the organization-level administrative membership.

The current implementation allows one owner per organization.

The first authorized member may claim ownership when no owner exists.

After an owner exists, another user cannot claim that organization.

### `viewer`

Newly registered users are initially linked as `viewer`.

The account registration flow does not immediately grant organization
administration privileges.

The user must go through the organization ownership claim process to become
the initial `internal_owner`.

### `external_auditor`

`external_auditor` is a membership role, not a tenant type.

It remains in the backend role model and authorization rules.

Its existence does not mean Radar still supports MSSP tenants or cross-tenant
auditor access.

The role's exact product semantics should be reviewed independently. The
frontend still contains legacy wording such as "MSSP Auditor", which should
not be treated as proof that the previous MSSP model is active.

### `banned`

`banned` is an organization membership restriction.

It must remain distinct from account suspension.

Do not remove it as part of tenant-type cleanup without reviewing all
authorization checks.

## 8. Organization membership and user management

### Decision

Workspace membership management remains part of the self-hosted model.

A user may be associated with an organization through
`tenant_organizations`.

The backend retains:

- Organization member listing.
- Adding an already registered user to an organization.
- Updating an organization member's role.
- Organization-level access checks.
- Tenant-scoped membership queries.

The `member/add` operation is not an invitation workflow.

It adds an existing user belonging to the same self-hosted tenant.

### Why membership management remains

A single tenant may contain multiple registered users.

Those users may require different permissions for the same organization.

Removing organization invitations therefore does not justify removing
membership management or role updates.

### Removed invitation workflow

The invitation workflow was removed:

- Invitation creation.
- Invitation listing.
- Invitation revocation.
- Invitation acceptance.
- Invitation token persistence and related API behavior.

New users register directly in the installation and are associated with its
organization membership model.

No invitation-based cross-tenant onboarding is part of the current
self-hosted architecture.

The frontend invitation UI and its API calls must be removed or updated to
match the backend. Their current presence is a migration inconsistency, not
a reason to restore the old backend endpoints.

## 9. Organization ownership and domain verification

### Decision

Organizations are resolved by their root domain.

Registration derives the domain from the user's email address and uses it to
find or create an organization.

New organizations are initially unverified.

The first authorized organization member may claim ownership if no
`internal_owner` exists.

A successful claim:

- Marks the organization as verified.
- Assigns the `internal_owner` membership to the claiming user.
- Prevents a different user/tenant from claiming ownership afterwards.

### Important security limitation

The current ownership claim implementation does not perform DNS or HTTP
proof of domain control.

It does not validate a verification token before marking the organization
verified.

The first-owner claim is therefore an application-level ownership claim,
not cryptographic proof that the user controls the domain.

The current implementation relies on the self-hosted installation's
registration and access boundary.

Do not describe this process as DNS or HTTP domain verification.

Do not reintroduce the old token workflow automatically. Any future domain
verification mechanism must be proposed as a separate security decision.

### Legacy verification token elements

The following elements remain in the backend:

- `organizations.verification_token`.
- Legacy token generation methods.
- Related repository/controller code.
- The disabled `GET /api/org/token` route, which returns 404.

The active organization registration flow does not generate or require these
tokens.

The token column and methods are deferred legacy cleanup, not an active
verification mechanism.

The disabled route must not be re-enabled without a new ADR.

## 10. Demo-mode removal

### Decision

The public demo guest-session mode has been removed.

Radar no longer grants anonymous guest sessions with special read-only
authorization behavior.

Normal authentication and membership authorization are the only supported
application access mechanisms.

The following concepts must not be reintroduced as part of ordinary
self-hosting:

- Guest JWT sessions.
- Guest-only read-only route policies.
- Public demo authentication mode.
- Demo-specific tenant flags.

A developer may still use a normal test account or seeded fixture in a
development environment. That is not a production demo mode.

## 11. Outbound email removal

### Decision

Outbound email delivery is not required for the current self-hosted
registration and authentication lifecycle.

The application must not require an external email provider to:

- Register a user.
- Activate a new user.
- Create a session.
- Associate the user with the installation's organization.

Email verification and invitation workflows are not part of the active
self-hosted onboarding model.

Commented-out verification code or obsolete email-related comments do not
constitute an active feature.

A future notification system must be introduced as a separate architectural
decision.

## 12. Scan execution and worker deployment

### Decision

Scan execution is separated from the API.

The API dispatches work to a scanner worker and receives events through the
webhook interface.

The supported deployment direction includes:

- Local Docker worker execution.
- AWS ECS/Fargate worker execution.

Local Docker is the default self-hosted installation mode.

### Why the worker remains separate

Separating the worker from the API keeps resource-intensive reconnaissance
work outside the HTTP application process.

The API remains responsible for authentication, authorization, orchestration,
event ingestion, persistence, and serving application data.

The worker is responsible for executing scan tasks and reporting events.

### Webhook authentication

The signed webhook contract and `RADAR_WEBHOOK_SECRET` remain necessary to
authenticate worker-to-API event delivery.

This is an internal service trust boundary, not a SaaS or MSSP feature.

Do not remove webhook authentication as part of the self-hosting migration.

### Deployment configuration

The orchestrator is the canonical installation entrypoint.

Local Docker worker execution is the default.

ECS/Fargate is an alternate deployment capability, not a requirement for a
normal local installation.

The Compose configuration and `.env.example` must remain consistent. A
documented ECS option must not be considered fully exposed through the
installer while Compose hardcodes the local provider.

## 13. Database fields and structures that must not be deleted casually

The following structures remain relevant to the current architecture:

| Structure                          | Reason                                                  |
| ---------------------------------- | ------------------------------------------------------- |
| `tenants`                          | Installation-level ownership and authorization boundary |
| `users.tenant_id`                  | Associates accounts with the installation               |
| `scans.tenant_id`                  | Associates scan data with the installation              |
| `tenant_organizations`             | Organization membership and authorization               |
| `granted_role`                     | Organization-level permissions                          |
| `users.status`                     | Account activation and suspension                       |
| `tenants.plan_tier`                | Existing entitlement contract                           |
| `tenants.tenant_type`              | Legacy/runtime contract and JWT compatibility           |
| `organizations.verified`           | Current organization ownership state                    |
| `organizations.verification_token` | Legacy persistence; not active verification             |
| `tenants.stripe_customer_id`       | Legacy billing-related persistence; not active billing  |

A field being unused by the current happy path does not automatically make
its removal safe.

Database cleanup must account for existing installations, migrations,
foreign keys, historical data, and frontend/backend contracts.

## 14. Known inconsistencies and deferred cleanup

The following findings are not accepted architectural decisions. They are
known discrepancies that require separate review.

They must not be silently treated as intended behavior.

### 14.1 Frontend invitation remnants

The backend invitation endpoints have been removed.

The frontend still contains invitation-related components, routes, schemas,
and API calls in the current `dev` branch.

The frontend API route contract test explicitly allows the removed invitation
routes temporarily.

This is transitional cleanup, not a supported feature.

### 14.2 `companyName` request field

The frontend signup form requires and sends `companyName`.

The backend registration controller derives the tenant name from the email
domain and does not currently use the supplied `companyName` value.

The contract should be reconciled in a separate change.

Do not assume that the field controls the persisted workspace name.

### 14.3 Corporate email restriction

The frontend signup schema rejects certain public email providers.

The backend registration controller currently validates email syntax but
does not enforce the same public-provider restriction.

The restriction is therefore a frontend validation rule, not an equivalent
backend security boundary.

If corporate email is a product requirement, server-side enforcement must
be decided and implemented separately.

### 14.4 Tenant singleton enforcement

The runtime intends to reuse one tenant per installation.

The database schema does not enforce a global singleton tenant.

The migration normalizes legacy tenant types but does not merge historical
tenant records.

Do not assume the migration has consolidated every previous multi-tenant
installation.

### 14.5 Organization ownership proof

The current ownership claim marks an organization verified without
cryptographic domain-control proof.

This behavior is implemented but its security tradeoff must be explicitly
reviewed before exposing installations to untrusted registration.

### 14.6 External auditor terminology

The `external_auditor` membership role remains in backend authorization.

Some frontend labels still refer to "MSSP Auditor".

The membership role and its user-facing name must be reviewed independently
from the removed MSSP tenant type.

### 14.7 Verification token residue

The verification token database column and legacy methods remain, while the
HTTP token route is disabled.

This is deferred cleanup, not an active ownership verification dependency.

### 14.8 Billing residue

The `free` plan and Stripe-related database field remain, but the inspected
self-hosted API does not have an active Stripe subscription workflow.

This is compatibility residue, not evidence of current billing behavior.

### 14.9 Obsolete email verification code

Some commented-out email verification methods and route declarations remain
in the backend.

They are inactive and should not be mistaken for a supported workflow.

### 14.10 Worker provider configuration

The orchestrator example environment documents ECS/Fargate configuration,
but the current Compose API environment hardcodes
`SCAN_WORKER_PROVIDER=local`.

The documentation and actual deployment configuration need to be aligned
before claiming that the standard Compose installer can select ECS through
`.env`.

## 15. Explicit non-goals

The self-hosted migration does not mean:

- Removing the tenant entity.
- Removing tenant IDs from persistence.
- Turning Radar into a single-user application.
- Removing organization membership.
- Removing organization-level roles.
- Removing scan ownership and authorization checks.
- Disabling authentication.
- Removing JWT session validation.
- Removing worker/API webhook authentication.
- Removing PostgreSQL persistence.
- Removing the distinction between account status and organization membership.
- Restoring MSSP cross-tenant access.
- Restoring public demo guest sessions.
- Restoring email-based invitation or activation requirements.

## 16. Open decisions requiring explicit product approval

The following questions are not fully settled by the current implementation.
Agents must not resolve them through opportunistic cleanup.

1. Should organization ownership require actual DNS/HTTP proof of domain
   control, or is the first-member claim sufficient for the intended
   deployment environment?
2. Should the corporate email restriction be enforced by the backend?
3. Should `external_auditor` remain a supported organization role, and what
   exact permissions should it have?
4. Should `companyName` be used by registration or removed from the frontend
   request contract?
5. Should the database enforce exactly one tenant per installation?
6. Should the legacy `verification_token` column and associated methods be
   removed in a dedicated migration?
7. Should `plan_tier` and `stripe_customer_id` remain in the self-hosted
   schema, or should billing-related persistence be separated from the
   self-hosted product?
8. Should ECS/Fargate selection be supported directly by the standard
   Docker Compose installer?

Until a decision is recorded, preserve the existing behavior and report the
discrepancy when a requested change touches one of these areas.

## 17. Related implementation history

The following pull requests provide implementation context:

- API #57 — Remove outbound email delivery.
- API #78 — Remove organization invitation workflow.
- API #79 — Remove public demo guest-session mode.
- API #81 — Retire MSSP tenant runtime and disable the organization token route.
- API #84 — Preserve `tenant_type` in the signed frontend session JWT.
- Frontend #94 — Remove MSSP auditor-related frontend files.
- Frontend #105 — Remove unused API proxies and validation token request.
- Frontend #106 — Add frontend API route contract tests.

These pull requests are implementation history. This ADR is the canonical
cross-repository architectural baseline.

## 18. Consequences

### Positive

- A self-hosted installation has a simpler operational and authorization
  model.
- Registration does not depend on external email delivery.
- Multiple users can collaborate inside one installation.
- Tenant isolation remains explicit in the data model.
- Worker execution remains independent from the API.
- Removed SaaS/MSSP/demo behavior cannot be accidentally reintroduced as
  ordinary self-hosted functionality.
- Future agents can distinguish intentional compatibility fields from
  supported product features.

### Tradeoffs

- Some legacy database fields and compatibility types remain.
- A few current frontend contracts still need cleanup.
- The tenant singleton assumption is not yet enforced by the database.
- Organization ownership verification has a weaker trust model than
  cryptographic DNS/HTTP verification.
- Premium entitlement remains part of the self-hosted authorization model,
  even though the installation does not represent a paid SaaS subscription.

### Enforcement

Any future change that alters one of the decisions in this ADR must:

1. Identify the affected decision.
2. Explain why the current decision is insufficient.
3. Document alternatives and tradeoffs.
4. Create a new ADR that supersedes or amends the relevant decision.
5. Include migration and cross-repository contract impact where applicable.
6. Add regression tests for the new behavior.
7. Update the decisions index in the same PR.
