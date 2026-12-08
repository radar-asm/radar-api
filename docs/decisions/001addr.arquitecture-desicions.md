# Architecture Decisions

**Project:** Radar
**Last reviewed:** 2026-12-08
**Status:** Living architecture document
**Scope:** Product model, self-hosted deployment, tenancy, identity, authorization, organization ownership and legacy compatibility.

---

## 1. Purpose

This document records the architectural decisions that define Radar's current product model.

Its purpose is to preserve the reasoning behind implementation choices so that future maintainers and coding agents do not interpret deliberate design decisions as bugs, unnecessary complexity or technical debt.

The document must answer two questions:

1. What does Radar intentionally do?
2. Why does Radar intentionally do it this way?

A coding agent must read this document before modifying authentication, tenancy, organizations, membership, authorization, registration, or related database structures.

A component that looks unused, legacy or inconsistent must not be removed solely because it appears unnecessary. First determine whether it is:

- An active product capability.
- A compatibility requirement.
- A transitional implementation.
- A known inconsistency awaiting cleanup.
- An obsolete feature that has already been approved for removal.

If a proposed change contradicts an accepted decision, the agent must identify the conflict before implementation. A new architectural decision may supersede an existing one, but it must not silently overwrite its rationale.

## 2. Product model

Radar is an open-source, self-hosted External Attack Surface Management (EASM/ASM) platform.

The intended deployment model is that a company operates its own Radar installation and controls its application, database, configuration and scanning infrastructure.

Radar is not currently designed as a hosted SaaS platform serving multiple independent customer tenants through one shared installation.

The primary installation target is the `radar` orchestrator repository, which coordinates the frontend, API and scanner worker.

The default deployment uses Docker Compose and a local worker. AWS ECS/Fargate remains an optional execution provider; it does not imply a return to the former MSSP multi-tenant product model.

### 2.1 Terminology

These concepts must not be confused:

| Concept         | Meaning in Radar                                                              |
| --------------- | ----------------------------------------------------------------------------- |
| Installation    | One deployed Radar instance with its own configuration and database           |
| Tenant          | The logical security and data boundary associated with that installation      |
| Organization    | A business/domain scope whose assets and scans are managed by Radar           |
| User            | An account registered in an installation                                      |
| Membership      | The relationship between a user and an organization within a tenant           |
| Membership role | The permissions granted to a user within an organization                      |
| Tenant type     | The type of tenant; currently only `company_internal` is supported at runtime |

A tenant is not the same thing as an organization.

A tenant represents the installation's logical customer boundary. An organization represents the business or domain scope being monitored.

An installation can contain multiple users. The user model is not single-user.

## 3. Accepted architectural decisions

### ADR-0001 — Use a single-tenant self-hosted installation model

**Status:** Accepted in the current implementation.

**Context**

Radar previously contained a tenant model intended to support MSSP/auditor workflows across multiple customer tenants.

That model introduced cross-tenant access paths, tenant-type-specific authorization and additional complexity that is not required by the current self-hosted product.

**Decision**

The normal self-hosted registration path resolves one tenant for the installation.

New registrations reuse that tenant instead of creating an independent tenant for every user.

The runtime supports only `company_internal`.

The application must not restore MSSP cross-tenant access or tenant-type-specific authorization branches as part of ordinary feature work.

**Important implementation detail**

`getOrCreateSelfHostedTenant` in `src/tenants/repository.ts` selects the first existing tenant:

`ORDER BY id ASC LIMIT 1`

If none exists, it creates one.

This is the behavior of the normal registration path. It is not a database constraint guaranteeing that every existing database contains exactly one physical tenant row.

Existing databases may retain historical tenant rows. The transition does not automatically merge or delete all tenant records.

**Consequences**

- Users registered through the normal flow share the installation tenant.
- Tenant-scoped queries and relationships remain in place.
- Existing tenant IDs and their associated data must not be casually deleted.
- Cross-tenant lookup exceptions must not be reintroduced.
- Removing the tenant abstraction entirely is not part of this decision.

**Non-goals**

- Turning Radar into a single-user application.
- Removing tenant IDs from scans, memberships or other persisted records.
- Merging or deleting historical tenant records without a separate migration decision.

---

### ADR-0002 — Retain tenant IDs as an isolation boundary

**Status:** Accepted in the current implementation.

**Context**

Radar no longer uses the former MSSP tenant model, but tenant-scoped relationships are still present throughout the application.

**Decision**

Keep the tenant abstraction and the `tenant_id` associations.

The tenant remains the installation's logical security boundary even though the normal self-hosted model uses one tenant.

Queries involving memberships, sessions, scans and organization access must continue to enforce tenant scope.

**Rationale**

Removing multi-tenant SaaS behavior does not automatically justify removing every data-isolation boundary from the database.

Retaining tenant IDs avoids a broad schema and repository rewrite without providing a corresponding product benefit.

It also preserves compatibility with existing installations and their persisted relationships.

**Consequences**

A query that retrieves an organization, membership or scan must not rely on user ID or organization ID alone where tenant scope is required.

Agents must not remove `tenant_id` from repositories, database relationships or authorization checks because the product is described as single-tenant.

---

### ADR-0003 — Retain organizations and organization memberships

**Status:** Accepted in the current implementation.

**Context**

The removal of MSSP tenant behavior could make the organization and membership model appear redundant.

It is not redundant.

**Decision**

Keep organizations as a distinct domain concept.

Organizations represent the business/domain scope associated with monitored assets, scans, scan history, deltas, vulnerability inventory and organization-level access control.

Keep the `tenant_organizations` relationship between users, tenants and organizations.

**Rationale**

The tenant identifies the installation's logical customer boundary. The organization identifies the scope of assets and access within that installation.

These two concepts have different responsibilities.

The organization model also provides the boundary required for organization-level RBAC and for grouping scan results.

**Consequences**

- Organization membership remains an active authorization mechanism.
- Organization-scoped access must continue to enforce tenant scope.
- Organization records must not be removed as part of MSSP tenant removal.
- Adding or managing a member is a separate operation from creating a tenant.

The normal signup path reuses an organization already associated with the installation tenant. If no organization exists, it creates or finds one using the registration domain.

This behavior assumes the installation has a primary company/domain context. It does not mean every new account creates a new organization.

---

### ADR-0004 — Remove the MSSP tenant type, retain the external auditor membership role

**Status:** Accepted in the current implementation.

**Context**

The previous `mssp_auditor` tenant type represented an MSSP-oriented operating model and was associated with cross-tenant access behavior.

The application also contains an `external_auditor` organization membership role.

These are different concepts.

**Decision**

Remove `mssp_auditor` as an active runtime tenant type.

The only tenant type supported by the runtime is:

`company_internal`

Retain `external_auditor` as an organization-scoped membership role.

**Rationale**

An external auditor role can still represent a collaborator who needs access to a specific organization inside a self-hosted installation.

That role does not require a separate MSSP tenant or cross-tenant access.

The current implementation requires users added through the direct membership service to already belong to the same self-hosted tenant.

**Consequences**

- `mssp_auditor` must not be reintroduced as a runtime tenant type.
- `external_auditor` must not be deleted merely because MSSP tenant support was removed.
- External auditor access remains scoped to organization memberships and endpoint-specific permissions.
- Cross-tenant organization queries are not permitted.

**Terminology warning**

The frontend still contains labels such as `MSSP Auditor`. Those labels are legacy product terminology and must not be interpreted as evidence that the MSSP tenant model remains supported.

The role name and its UI wording are separate concerns.

---

### ADR-0005 — Use organization membership roles for organization authorization

**Status:** Accepted in the current implementation.

**Decision**

Organization access is controlled by membership roles:

| Role               | Meaning                                                        |
| ------------------ | -------------------------------------------------------------- |
| `internal_owner`   | Organization owner with organization administration privileges |
| `viewer`           | Regular organization member with permitted application access  |
| `external_auditor` | Organization-scoped external audit/collaboration role          |
| `banned`           | Membership denied access to the application                    |

The global application user role and the organization membership role are separate fields with different responsibilities.

A normal user account is created with the standard application role `user`. Its organization permissions come from its membership.

**Ownership constraint**

Only one `internal_owner` is allowed per organization.

The ownership claim and member-role update logic enforce this restriction.

**Consequences**

- Do not replace organization membership authorization with global user roles.
- Do not grant every registered user `internal_owner`.
- Do not interpret `external_auditor` as a tenant type.
- Do not remove `banned` without replacing its organization-level access-denial behavior.

---

### ADR-0006 — Register users as active without email verification

**Status:** Accepted in the current implementation.

**Context**

The self-hosted model removed the outbound email delivery dependency.

The application no longer relies on an email verification workflow to activate newly registered accounts.

**Decision**

New users are created with:

`status = active`

The normal self-hosted registration flow does not require an email confirmation link.

**Rationale**

A self-hosted installation should not require the operator to configure and maintain an external email delivery service merely to create the first account or use the application.

Without an active email delivery and verification workflow, creating users as `unverified` would block normal authentication without providing a usable activation mechanism.

**Important implementation detail**

The database schema still declares `users.status` with a default of `unverified`.

However, `PostgresUserRepository.createNewUser` explicitly inserts the new user with `active`.

The effective behavior of normal registration is therefore active, not the schema default.

**Retained statuses**

- `active`: account may authenticate, subject to membership permissions.
- `suspended`: account is denied access.
- `unverified`: retained in the model and schema, but not the normal new-user registration state.

**Email policy warning**

The frontend requires a corporate email address and rejects a limited set of public email providers.

This is a registration policy, not proof of identity or proof of control over the domain.

It must not be described as email verification.

---

### ADR-0007 — Assign the Premium plan to self-hosted installations

**Status:** Accepted in the current implementation. Business rationale should remain explicit.

**Context**

Radar retains a `free` / `premium` plan model.

The backend also contains feature gates that use `plan_tier`.

For example, historical scan access is restricted to Premium.

**Decision**

The normal self-hosted tenant bootstrap forces:

`plan_tier = premium`

This applies both when creating the first self-hosted tenant and when reusing an existing tenant through `getOrCreateSelfHostedTenant`.

**Rationale**

The intended self-hosted product is not a free SaaS trial.

The self-hosted operator runs the software locally or in infrastructure they control. The installation should receive the full self-hosted feature set without requiring a paid subscription workflow.

Premium currently acts as the entitlement value needed to pass existing Premium feature gates, including historical scan access.

It should not be interpreted as evidence that a self-hosted user has purchased a commercial subscription.

**Important implementation detail**

The database schema still declares:

`plan_tier DEFAULT 'free'`

The generic `createTenant` repository method also inserts without explicitly setting the plan, so it relies on the database default.

The self-hosted registration path is different: `getOrCreateSelfHostedTenant` explicitly creates or updates the tenant as Premium.

Therefore, the generic creation path and the self-hosted bootstrap path do not have identical behavior.

**Consequences**

- Do not change the self-hosted bootstrap to `free` without an explicit product decision.
- Do not introduce billing checks into self-hosted registration by assuming Premium means a paid subscription.
- Do not remove Premium feature gates without checking which product capabilities they protect.
- If billing is introduced in the future, subscription state and feature entitlements should be considered separately.

**Legacy field**

`stripe_customer_id` remains in the database model.

Its presence alone does not mean that Stripe billing is an active part of the self-hosted registration flow. Any removal requires a separate usage and migration audit.

---

### ADR-0008 — Require an explicit initial organization ownership claim

**Status:** Accepted in the current implementation. Trust assumptions must remain documented.

**Context**

New users are not automatically granted organization ownership during registration.

The normal registration path creates the user and links them to the installation's organization with the `viewer` role.

**Decision**

The first authorized member who successfully claims ownership becomes the `internal_owner` of that organization.

The claim is performed through the organization ownership flow.

Only one owner is allowed. Later claims are accepted only for the existing owner under the same tenant and user identity.

**Rationale**

Registration and organization administration are separate operations.

A newly registered account receives ordinary membership access. Organization ownership is an explicit claim rather than an automatic privilege escalation for every registration.

This also preserves the single-owner rule.

**Important implementation detail**

The organization validation route allows a `viewer` to attempt the initial claim. This is necessary because a new installation may not have an existing owner.

**Verification semantics**

The current self-hosted claim flow does not prove domain ownership through DNS or HTTP.

`claimOwnership` marks the organization as verified when the first owner is successfully assigned.

Therefore, in the current implementation:

`organizations.verified = 1`

means that the organization ownership claim has been completed in the self-hosted installation.

It must not be described as cryptographic, DNS-based or HTTP-based proof that the user controls the public domain.

The organization is initially created as unverified. The ownership claim changes that state.

**Security assumption**

This model assumes that the self-hosted installation is operated within a trust boundary controlled by the company.

If Radar is exposed as a public registration service, first-claim ownership is not equivalent to proving domain ownership. A stronger verification mechanism would require a separate architectural decision.

---

### ADR-0009 — Remove the public demo and guest-session mode

**Status:** Accepted in the current implementation.

**Context**

The previous demo mode granted guest sessions special read-only access.

This authentication and routing mode is not required for the self-hosted product.

**Decision**

Do not provide public guest/demo sessions as part of the normal product.

Normal access requires an authenticated user with valid organization membership and permissions.

**Consequences**

- Do not reintroduce guest JWT claims.
- Do not reintroduce a read-only guest route policy.
- Do not add special demo tenants to normal registration or authorization.
- Do not treat demo-session behavior as a supported access path.

The demo mode removal is separate from MSSP tenant removal and organization ownership.

---

### ADR-0010 — Remove invitation workflows but retain direct same-tenant membership management

**Status:** Backend removal accepted; frontend cleanup still pending.

**Context**

The old invitation workflow allowed a user to invite an email address, persist an invitation, send or expose an invitation token, and accept or revoke that invitation.

That workflow depended on invitation endpoints and email-related behavior that are not part of the current self-hosted model.

**Decision**

The backend invitation workflow is removed.

The following operations are not supported:

- Create an organization invitation.
- List pending organization invitations.
- Revoke an invitation.
- Accept an invitation token.
- Reject an invitation token.

The `invitations` persistence table is dropped by the current migration.

**What remains**

Direct organization membership management is a separate capability.

The backend still supports adding an existing user to an organization, provided that the target user already belongs to the same self-hosted tenant.

Owner-controlled membership management and role changes are not the same thing as sending an invitation.

**Rationale**

Users belong to the self-hosted installation. A user must already have an account in that installation before being directly added to an organization.

This avoids preserving an email invitation system that depends on onboarding users from outside the installation's tenant.

**Consequences**

- Do not restore invitation endpoints to solve ordinary membership-management requirements.
- Do not add outbound email delivery merely to support the old invitation UI.
- Preserve direct same-tenant membership management where required.
- Preserve membership role changes and owner authorization.

The `invited_by` relationship can still record which user added another user to an organization. Its persistence does not mean the old invitation-token workflow remains active.

---

### ADR-0011 — Retain selected legacy fields and contracts during the transition

**Status:** Transitional compatibility.

**Context**

Removing an active product capability does not automatically make every related database field or API claim safe to delete.

Some structures are retained to preserve persisted data, avoid unnecessary destructive migrations or maintain contracts with other repositories.

**Decision**

The following elements are intentionally not equivalent to active MSSP or SaaS functionality.

#### Tenant type in the database

The runtime accepts only `company_internal`.

The PostgreSQL CHECK constraint still accepts the historical `mssp_auditor` value.

The migration normalizes existing `mssp_auditor` tenant rows to `company_internal`.

The migration preserves tenant IDs and existing user, organization, membership and scan relationships.

The legacy database value must not be reintroduced into runtime authorization.

#### `tenant_type` in the session JWT

The backend continues to include `tenant_type` in the signed session JWT.

The frontend `SessionClaimsSchema` requires this claim.

The backend authorization middleware ignores this claim when resolving permissions. It is retained for the frontend session contract and currently has the value `company_internal`.

This behavior was restored in `radar-api` PR #84 after the frontend contract mismatch was identified.

Do not remove the claim without deliberately changing and testing the frontend session contract.

#### Organization verification tokens

The old organization token flow is not an active self-hosted ownership mechanism.

`GET /api/org/token` is deliberately disabled and returns 404.

The `organizations.verification_token` database column and some legacy repository/service methods remain in the codebase.

The current ownership claim flow does not depend on these tokens.

Their removal requires a separate audit and database migration. Do not reactivate them merely because the methods still exist.

#### User and membership model values

Some broader model values remain in the schema and TypeScript types:

- Global user roles such as `platform_admin` and `support`.
- User status `unverified`.
- Membership role `banned`.

Their presence must not be interpreted as permission to restore the previous SaaS or MSSP product behavior.

Before removing them, audit existing data, active authorization checks and migration requirements.

---

## 4. Known inconsistencies and pending cleanup

The following items are not accepted architectural decisions. They are implementation inconsistencies or transitional leftovers.

An agent must not treat them as reasons to restore removed backend features.

### 4.1 Frontend invitation UI still exists

The backend invitation workflow has been removed, but the frontend still contains invitation-related code.

The frontend route-contract test explicitly lists these removed backend paths as temporary exceptions:

- `/api/org/invite`
- `/api/org/invite/accept`
- `/api/org/invite/list`
- `/api/org/invite/revoke`

The test documents that these routes must be removed together with their frontend callers in a separate cleanup PR.

Relevant frontend areas include:

- `components/(platform)/dashboard/organization/InvitationFormComponent.tsx`
- `components/(platform)/dashboard/organization/OrganizationAccessTables.tsx`
- `app/(platform)/dashboard/[orgId]/invitation/page.tsx`
- Invitation-related API proxies and Zod contracts.

This is a known transitional mismatch. The existence of these components does not mean the invitation API is supported.

### 4.2 MSSP terminology remains in the frontend

Some UI labels still say `MSSP Auditor`.

The `external_auditor` membership role remains valid, but the old MSSP product terminology is misleading.

The UI wording should be aligned with the self-hosted product without deleting the underlying role unless its authorization purpose is separately reviewed.

### 4.3 Organization verification terminology is misleading

The frontend and some contracts still use DNS/HTTP verification terminology.

The active backend flow performs an ownership claim, not a DNS/HTTP proof of domain control.

Documentation and UI must not claim that the domain was externally verified unless such a verification mechanism is actually implemented.

### 4.4 Database defaults differ from self-hosted registration behavior

The current schema declares:

- `tenants.plan_tier DEFAULT 'free'`
- `users.status DEFAULT 'unverified'`

The self-hosted registration path explicitly overrides these values:

- Tenant: `premium`
- User: `active`

The actual registration behavior must be understood from the repository/service flow, not inferred from the schema defaults alone.

Do not change either default or its override without understanding every creation path and its intended behavior.

### 4.5 Legacy organization token code remains

The disabled token endpoint, `verification_token` column and old token-generation methods remain.

They are not part of the active ownership claim flow.

This is a candidate for a future isolated cleanup, not permission to reactivate the old token flow.

### 4.6 Legacy application roles and billing fields remain

The schema and types still contain broader global roles and `stripe_customer_id`.

Their current product purpose must be audited before removal.

Do not assume they represent active platform support or active billing merely because the fields remain.

### 4.7 Legacy membership provenance naming remains

The membership table retains `invited_by`, and the frontend contract uses `invitedByEmail`.

The current direct membership operation can use this field to record which user added the member.

The naming is legacy terminology and should not be used as evidence that email invitations are still supported.

### 4.8 Legacy demo database fields require a separate migration audit

The demo guest-session feature has been removed from the runtime and current schema definition.

Do not assume that every pre-existing database has had every historical demo-related column physically removed. Any destructive cleanup of old installations must be verified and handled through an explicit migration.

---

## 5. Non-goals

The current self-hosted architecture does not include:

- A shared hosted SaaS installation serving unrelated customer tenants.
- MSSP cross-tenant organization access.
- Public guest/demo sessions.
- Email-based account activation.
- Email invitation and invitation-token workflows.
- Automatic owner privileges for every newly registered user.
- A requirement to configure a billing provider to use the self-hosted application.

The following structures are not automatically obsolete just because the MSSP product model was removed:

- Tenant IDs and tenant-scoped relationships.
- Organizations.
- Organization memberships.
- Organization RBAC roles.
- The `external_auditor` membership role.
- User suspension state.
- Historical compatibility fields and migration logic.

---

## 6. Rules for coding agents

Before making changes to authentication, tenants, organizations, membership, registration, plans or authorization:

1. Read this document first.
2. Read the relevant existing ADRs and linked implementation docs.
3. Inspect the current code and migration behavior.
4. Identify whether the relevant structure is active, transitional or legacy.
5. Do not infer that a component should be deleted solely because it looks inconsistent.
6. Do not restore removed MSSP, demo, email or invitation behavior without an explicit product decision.
7. Do not remove database fields or constraints without considering existing installations and migration safety.
8. If code conflicts with an accepted decision, report the conflict before changing the architecture.
9. If a new decision supersedes an existing one, create a new ADR and link it to the superseded decision.
10. Reference relevant ADRs in the implementation PR.

Architectural decisions must be changed deliberately, not accidentally through cleanup work.

---

## 7. Source references

### Backend implementation

- `src/tenants/repository.ts`
- `src/tenants/service.ts`
- `src/users/service.ts`
- `src/users/repository.ts`
- `src/organizations/repository.ts`
- `src/organizations/service.ts`
- `src/organizations/routes.ts`
- `src/composition/router.ts`
- `middlewares/permision.ts`
- `infra/schema.ts`
- `infra/migration.ts`

### Frontend implementation

- `lib/auth/contracts.ts`
- `lib/auth/session.ts`
- `components/(marketing)/singup/signup-actions.ts`
- `lib/organizations/contracts.ts`
- `tests/apiRouteContracts.test.mjs`
- `components/(platform)/dashboard/organization/`

### Existing architecture and migration documentation

- `docs/mssp-auditor-removal-inventory.md`
- `docs/self-host-organization-api-transition.md`
- `docs/demo-mode-removal-scope.md`

### Relevant implementation PRs

- API: [#78 — Remove organization invitation workflow](https://github.com/radar-asm/radar-api/pull/78)
- API: [#79 — Remove public demo guest-session mode](https://github.com/radar-asm/radar-api/pull/79)
- API: [#81 — Retire MSSP tenant runtime](https://github.com/radar-asm/radar-api/pull/81)
- API: [#84 — Preserve tenant type in frontend session JWT](https://github.com/radar-asm/radar-api/pull/84)
- Frontend: [#105 — Remove unused API proxies and validation token request](https://github.com/radar-asm/radar-user-platform/pull/105)
- Frontend: [#106 — Check frontend API calls against existing backend routes](https://github.com/radar-asm/radar-user-platform/pull/106)

**Review note:** This document records the current implementation state as of 2026-12-08. Transitional items must be updated when their corresponding cleanup is merged. An implementation change does not automatically change the architectural decision.
