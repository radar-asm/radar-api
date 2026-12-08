# Frontend usage of API endpoints: audit

This audit compares every route registered in `radar-api` (`dev`) with every call made by
`radar-user-platform` (`dev`). It complements `self-host-organization-api-transition.md`, which lists
the endpoints whose frontend relationship had to be reviewed.

Frontend calls were collected from server-side `fetch(${apiUrl}/api/...)` calls and from the Next.js
proxy handlers under `app/api/**`. Backend routes were collected from the `router.get/post` calls in
`src/**/routes.ts`.

## Summary

| Category                                 | Count                                                         |
| ---------------------------------------- | ------------------------------------------------------------- |
| Backend routes                           | 25 (one more route, `GET /api/user/verify`, is commented out) |
| Frontend calls to removed backend routes | 6                                                             |
| Frontend proxy routes with no caller     | 3                                                             |
| Backend routes with no frontend caller   | 6 (plus `POST /api/webhook`, used by the worker)              |

## 1. Frontend calls to routes that no longer exist

These calls always fail. The backend routes were removed by the invitation and demo-mode removal PRs.

| Backend route called                              | Frontend caller                                                                            | Action                                                         |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------ | -------------------------------------------------------------- |
| `POST /api/org/invite`                            | `app/api/organization/add/route.ts` (used by `InvitationFormComponent`)                    | Migrate to `POST /api/org/member/add` (see section 4)          |
| `POST /api/org/invite/revoke`                     | `app/api/organization/invites/revoke/route.ts` (used by `RemoveMemberButton`)              | Remove; no backend replacement                                 |
| `GET /api/org/invite/accept`                      | `app/(platform)/dashboard/[orgId]/invitation/page.tsx`, `.../organization/accept/page.tsx` | Remove both pages                                              |
| `GET /api/org/invite/list`                        | `app/(platform)/dashboard/[orgId]/organization/page.tsx`                                   | Remove the pending-invitations list                            |
| `GET /api/delta/global`, `GET /api/organizations` | `app/api/homeDelta/route.ts`                                                               | Remove; the proxy has no caller either                         |
| `POST /api/user/login` (demo session)             | `app/api/login/demo/route.ts`                                                              | Remove; demo mode no longer exists and the proxy has no caller |

## 2. Frontend proxy routes with no caller

| Proxy                                | Note                                                                         |
| ------------------------------------ | ---------------------------------------------------------------------------- |
| `app/api/homeDelta/route.ts`         | Also targets a removed backend route                                         |
| `app/api/login/demo/route.ts`        | Demo mode was removed                                                        |
| `app/api/org/member/update/route.ts` | Duplicate of `app/api/organization/update/route.ts`, which is the one in use |

## 3. Unnecessary or repeated calls

### `GET /api/org/token`

`useOrganizationValidation.ts` requests `/api/organization/token` (proxy to `GET /api/org/token`)
every time the validation sheet opens. The backend gates this route with
`requireTenantType(["mssp_auditor"])`, so a self-hosted `company_internal` user always receives an
error. The token is not rendered in the validation sheet either. Action: remove the token request,
its proxy route and `OrganizationTokenResponseSchema` from the frontend. On the backend, the route can
be removed together with the `mssp_auditor` logic (see `mssp-auditor-removal-inventory.md`).

### `GET /api/my-organizations`

Requested from four places:

- `app/(platform)/dashboard/page.tsx` (server)
- `app/(platform)/dashboard/[orgId]/dashboard-data.ts` (server)
- `app/(platform)/dashboard/[orgId]/organization/page.tsx` (server)
- `context/organizationProvider.tsx` through the proxy `app/api/organization/route.ts` (client)

The calls are not wrong individually, but one dashboard navigation can trigger more than one
request. Review whether the server-side results can be shared through the layout or the
`OrganizationProvider` instead of being requested again.

## 4. Backend routes with no frontend caller

| Route                             | Handler                                                     | Recommendation                                                                                                                                                                                                                                                                                                                                                           |
| --------------------------------- | ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `POST /api/org/member/add`        | `OrganizationController.addMember` (body: `email`, `role`)  | **Keep.** The frontend "add member" form still sends `email` and `role` to the removed invite route. Point `app/api/organization/add/route.ts` to this endpoint.                                                                                                                                                                                                         |
| `GET /api/scans/my-organizations` | `ScanController.getMyOrganizations`                         | Not a duplicate of `/api/my-organizations` (see the transition doc). The frontend keeps an `auditorOrganizationScans` prop through `layout.tsx`, `OrganizationProvider` and `DashboardHeader`, but it is always `[]` and the endpoint is never called. Decide whether the recent-scans list is still wanted; if not, remove the endpoint and the frontend prop together. |
| `GET /api/scan/ips`               | `ScanController.getScanIpGroups`                            | The frontend groups hosts by IP on the client (`toggleIpGrouping` in `data-table-filters.tsx`). Candidate for removal.                                                                                                                                                                                                                                                   |
| `GET /api/scan/ip/hosts`          | `ScanController.getScanIpHosts`                             | Same as above. Candidate for removal.                                                                                                                                                                                                                                                                                                                                    |
| `GET /api/user`                   | `UserController.getUserById`                                | The frontend builds the session user from the JWT claims (`toSessionUser`). Candidate for removal.                                                                                                                                                                                                                                                                       |
| `POST /api/org`                   | `OrganizationController.findOrg` (find or create by domain) | `POST /api/org/validation` already finds or creates the organization during the ownership claim. Candidate for removal after confirming no other client uses it.                                                                                                                                                                                                         |

`POST /api/webhook` and `GET /api/events` are not called by frontend pages directly: the webhook is
called by scan workers and the events stream is consumed through `app/api/events/route.ts`. Both stay.

## Proposed order

1. Frontend PR: remove sections 1–3 (dead calls, unused proxies, token request) and point the
   add-member proxy to `POST /api/org/member/add`.
2. Frontend test: assert that every backend path used by the frontend exists in the backend route list,
   so removed routes cannot be called again silently.
3. Backend PR: remove the candidates in section 4 that are confirmed unused, with their controller,
   service and repository code and tests.
