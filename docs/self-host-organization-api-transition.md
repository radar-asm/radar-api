# Self-host API transition: organization invitations

This document describes the API contract changes for the self-hosted organization model. It is intended for the frontend migration.

## Removed endpoints

The organization invitation workflow is removed. Users registered in a Radar self-hosted instance are already members of the default organization; invitation creation and acceptance are no longer part of the user lifecycle.

| Method | Endpoint | Former function |
|---|---|---|
| POST | `/api/org/invite` | Create an organization invitation for an existing/external email |
| GET | `/api/org/invite/list` | List pending invitations for an organization |
| POST | `/api/org/invite/revoke` | Revoke a pending invitation |
| GET | `/api/org/invite/accept` | Accept an invitation using its token |
| POST | `/api/org/invite/reject` | Reject an invitation using its token |

Frontend views, API calls, invitation state, and invitation-specific UI should be removed when this backend change is merged.

## Endpoints whose frontend relationship must be reviewed

| Method | Endpoint | Function / relationship |
|---|---|---|
| GET | `/api/org/members` | Lists members of the organization selected in the authenticated context. Retain for owner team management. |
| POST | `/api/org/member/add` | Adds an already registered user to the selected workspace. This is workspace membership management, not an invitation flow. |
| POST | `/api/org/member/update` | Changes a member's role in the selected organization. |
| POST | `/api/org/validation` | Currently creates/finds an organization and attempts the initial ownership claim. Its ownership workflow is scheduled for a separate change. |
| POST | `/api/org` | Finds or creates an organization from a domain. Review its frontend caller and ownership relationship; do not treat it as an invitation endpoint. |
| GET | `/api/my-organizations` | Returns organizations/workspaces the current user belongs to, including membership role and latest scan ID. |
| GET | `/api/scans/my-organizations` | Returns up to five organizations with the user's latest completed scan, ordered by recent scan activity. It is scan-history/dashboard data, not the user's organization membership list. |

## `GET /api/scans/my-organizations` versus `GET /api/my-organizations`

These endpoints are not equivalent in the current implementation:

- `/api/my-organizations` is backed by the tenant organization repository. It returns the user's organization memberships, roles, verification state, and each organization's latest scan ID. The repository has a legacy `mssp_auditor` branch that permits cross-tenant membership lookup.
- `/api/scans/my-organizations` is backed by the scan repository. It returns up to five distinct organizations for which the user has an allowed membership in the same tenant and which have completed scans. It includes the latest completed scan ID, target root, and timestamp for each organization.

The scan endpoint's SQL explicitly scopes both `scans.tenant_id` and `tenant_organizations.tenant_id` to the authenticated tenant. It does not use the MSSP cross-tenant query branch. Its behavior is therefore not, by itself, legacy MSSP auditor history.

Frontend guidance: use `/api/my-organizations` for workspace selection and membership. Use `/api/scans/my-organizations` only where the UI needs a recent-completed-scan organization list. Do not remove the latter as a duplicate without checking its caller and intended dashboard behavior.

## Scope boundary

This change removes invitation endpoints and their directly associated controller, service, repository, and test behavior. It does not remove workspace membership management, organization ownership, tenant-scoped scan access, or the organization role model.
