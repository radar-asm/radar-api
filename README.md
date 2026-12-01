# radar-api

## Local Setup

```bash
bun install
export DATABASE_URL='postgres://USER:PASSWORD@HOST:5432/DATABASE?sslmode=require'
bun run dev
```

The API requires `DATABASE_URL` and applies the PostgreSQL schema on startup. Set the same variable in the Render service environment; for Neon, copy the pooled connection string from the Neon dashboard.

To run the development seed against the configured database:

```bash
bun run src/seed.ts
```

The seed truncates application tables and is intended only for a disposable development database. Existing data in `data/radar.db` is not imported automatically; export/import it separately before switching a live deployment.

## Guest (Demo) Sessions

The public frontend offers **Continue as Guest**, which opens a read-only session on a seeded demo organization. No credentials are involved.

### Setup

```bash
bun run seed:demo              # idempotent; touches only the demo tenant
export DEMO_GUEST_ENABLED=true # the endpoint returns 404 unless this is "true"
```

`seed:demo` creates one tenant flagged `tenants.is_demo`, one user with an unusable random password, and the fictional organization `radar-demo.example`. That organization has four completed scans, and Delta History between them is computed by the real delta engine. All data is sanitized: the domain uses the reserved `.example` TLD and the IPs come from the RFC 5737 documentation ranges. Re-running the seed replaces only the demo tenant's scans.

| Variable                     | Default     | Purpose                               |
| ---------------------------- | ----------- | ------------------------------------- |
| `DEMO_GUEST_ENABLED`         | unset (off) | Enables `POST /api/auth/guest`.       |
| `DEMO_GUEST_SESSION_SECONDS` | `900`       | Guest token lifetime. Capped at 3600. |

### `POST /api/auth/guest`

Takes no body and returns the same shape as `/api/user/login`, plus `sessionKind: "guest"`, `readOnly: true` and `organizationId`. The JWT carries `sessionKind: "guest"`, `readOnly: true` and a unique `jti`.

### Enforcement

- **Read-only is enforced by the API router.** For a read-only session, every authenticated route is denied with `403 READ_ONLY_SESSION` unless the route was registered with `READ_ONLY_SAFE`. New routes are therefore closed to guests by default. `test/integration/guestSession.test.ts` pins the exact allowlist, so opening a route to guests requires changing that test.
- **Tenant isolation.** The guest identity is a `viewer` of the demo organization only. The scan, delta and host queries already scope by tenant and membership. Session issuance fails closed (`503 DEMO_UNAVAILABLE`) unless the setup is isolated: exactly one active demo user without a platform role, exactly one `viewer` membership, and no non-demo tenant linked to that organization.
- **The demo identity cannot be reached another way.** Password login for demo-tenant users is rejected, and signup with the demo organization's domain is refused.

### Abuse controls

- 10 sessions per client IP per 10 minutes, and 120 sessions per minute globally. Both limits return `429` with `Retry-After`.
- Issuing a session writes nothing to the database. The identity lookup is cached for 60 s, and each token is short-lived and read-only.
- The per-IP limit keys on `X-Forwarded-For`. The frontend proxy forwards the visitor's address. Behind an untrusted proxy that header can be spoofed, and the global cap is the backstop.

## Scan Filters And Shared IPs

All endpoints below require the user's existing authenticated session/token. The tenant is taken from the authentication context; do not send a `tenantId` query parameter.

### Endpoints

| Method and path                   | Required query    | Result                                                                                                  |
| --------------------------------- | ----------------- | ------------------------------------------------------------------------------------------------------- |
| `GET /api/scan/last`              | `target` optional | Latest scan report; response body is the report directly, or `null` when no scan is found.              |
| `GET /api/scans/my-organizations` | none              | Auditor's 5 latest organizations with a completed scan they initiated; response is `{ success, data }`. |
| `GET /api/scan`                   | `scanId`          | Hosts for a selected scan (delta view); response is `{ success, data }`.                                |
| `GET /api/scan/ips`               | `scanId`          | IP groups for a selected scan, sorted by unique host count descending; response is `{ success, data }`. |
| `GET /api/scan/ip/hosts`          | `scanId`, `ip`    | Hosts in the selected scan that share the IP; response is `{ success, data }`.                          |

The four paginated scan-data endpoints accept pagination and the filters below. `/api/scans/my-organizations` is a compact history list and does not accept those filters. `/api/scan/host` and `/api/scan/report` are not affected by these filters.

`GET /api/scans/my-organizations` is restricted to `mssp_auditor` tenants and lists one latest completed scan per organization, ordered by scan date descending, limited to five organizations. The query is scoped by both the authenticated `tenantId` and `userId`. The scan table does not persist an OSINT-mode flag, so the endpoint intentionally lists all completed scans initiated by that auditor, not only scans explicitly launched with OSINT mode.

For endpoints that receive a `scanId` (`/api/scan`, `/api/scan/ips`, `/api/scan/ip/hosts`, `/api/scan/report`, and `/api/delta`), access is allowed to the scan creator in the same tenant, or to an `internal_owner` member of that scan's organization. Other callers receive `404`. The organization historical endpoint `/api/delta/historic` returns scans created by the requesting auditor plus scans from organizations they own.

### Query Parameters

| Parameter                                       | Type               | Example                               | Meaning                                                                                                                                                        |
| ----------------------------------------------- | ------------------ | ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `page`                                          | positive integer   | `page=2`                              | 1-based page; defaults to `1`.                                                                                                                                 |
| `limit`                                         | positive integer   | `limit=25`                            | Items per page; defaults to `50`, maximum `100`.                                                                                                               |
| `include.asn` / `exclude.asn`                   | ASN string or list | `include.asn=AS64500,AS7303`          | ASN format is `AS` followed by digits; comparison is case-insensitive.                                                                                         |
| `include.httpStatus` / `exclude.httpStatus`     | integer or list    | `include.httpStatus=200,301`          | HTTP status codes from `100` to `599`; `0` means no HTTP status was observed.                                                                                  |
| `include.ports` / `exclude.ports`               | integer or list    | `exclude.ports=22,3389`               | Ports from `1` to `65535`. A host matches an included port if it has at least one of the listed ports; excluded ports remove a host if it has any listed port. |
| `include.webTechStack` / `exclude.webTechStack` | string or list     | `include.webTechStack=Apache%202.2.2` | Exact technology label from `filters.webTechStack`; matches the server value or detected HTTP stack, case-insensitively.                                       |

Lists may be comma-separated or repeated query keys. Values within the same filter are ORed; different filters are ANDed. For example, `include.asn=AS64500,AS7303&include.ports=80,443` means ASN 64500 or 7303, and also port 80 or 443. Empty/missing includes do not restrict results; empty/missing excludes remove nothing. Invalid filter values return HTTP 400.

Examples:

```text
GET /api/scan/last?target=example.com&page=1&limit=25&include.asn=AS64500&include.ports=80,443&exclude.httpStatus=500
GET /api/scan?scanId=42&page=2&limit=25&include.httpStatus=200,301&exclude.webTechStack=nginx
GET /api/scan/ips?scanId=42&page=1&limit=25&exclude.ports=22
GET /api/scan/ip/hosts?scanId=42&ip=203.0.113.8&page=1&limit=50&include.webTechStack=Apache%202.2.2
```

For dynamic frontend filters, append each selected value with `URLSearchParams`; this avoids hand-built query strings and handles encoding:

```ts
type ScanFilterValues = {
  asn?: string[];
  httpStatus?: number[];
  ports?: number[];
  webTechStack?: string[];
};

type ScanFilters = {
  include?: ScanFilterValues;
  exclude?: ScanFilterValues;
};

function appendScanFilters(params: URLSearchParams, filters: ScanFilters): void {
  for (const mode of ["include", "exclude"] as const) {
    const values = filters[mode];
    for (const name of ["asn", "httpStatus", "ports", "webTechStack"] as const) {
      const selected = values?.[name] ?? [];
      if (selected.length > 0) params.set(`${mode}.${name}`, selected.join(","));
    }
  }
}

const params = new URLSearchParams({ scanId: "42", page: "1", limit: "25" });
appendScanFilters(params, {
  include: { asn: ["AS64500"], ports: [80, 443] },
  exclude: { httpStatus: [500] },
});
const url = `/api/scan/ips?${params.toString()}`;
```

### Response Types

JSON numbers are JavaScript `number` values (database `bigint` IDs are serialized as numbers). Hosts in these list responses contain the fields below; optional analysis evidence may be absent until available.

````ts
type Pagination = {
  page: number;
  limit: number;
  total: number;
  totalPages: number;
  hasNext: boolean;
  hasPrevious: boolean;
};

type ScanHost = {
  id: number;
  scanId: number;
  status: string; // scan state, e.g. "done"
  host: string;
  ip: string | null;
  asn: string | null;
  url?: string;
  priority: number;
  analysis_phase: 2 | 3;
  analysis_state: "partial" | "complete" | "failed";
  analysis_confidence: "low" | "medium" | "high";
  evidence?: {
    dns: boolean;
    asn: boolean;
    http: boolean;
    whois: boolean;
    nmap: boolean;
    whatweb: boolean;
  };
  webserver: string;
  open_ports: Array<{
    port: number;
    service: string | null;
    protocol: number;
    version: string | null;
    transport: number;
  }>;
  http_intel: {
    protocol: number;
    status: number; // 0 means no HTTP status was observed
    security: { hsts: boolean; csp: boolean; xfo: boolean; nosniff: boolean };
    server: string;
    poweredBy: string | null;
    attempts: Array<{
      method: string;
      header: string | null;
      status: number;
      size: number;
      timestamp: string;
    }>;
    error: string | null;
    cookies: boolean;
  };
  http_stack: Array<{ name: string; version: string | null }>;
};

type ScanReport = {
  scanId: number;
  createdAt: string;
  totalHosts: number; // total after filters, before pagination
  previousAssetsCount?: number;
  filters: {
    httpStatus: number[];
    Ports: number[];
    ASN: string[];
    webTechStack: string[];
  };
  pagination: Pagination;
  hosts: ScanHost[];
};

type ApiResult<T> = { success: true; data: T };

type ScanIpGroups = {
  scanId: number;
  ips: Array<{ ip: string; subdomainCount: number; asn: string | null }>;
  pagination: Pagination; // total counts IP groups, not hosts
};

type MyOrganizationScan = {
  organizationId: number;
  organizationName: string | null;
  targetRoot: string;
  scanId: number;
  createdAt: string;
};

type MyOrganizationsResponse = ApiResult<MyOrganizationScan[]>; // GET /api/scans/my-organizations


Example response:

```json
{
  "success": true,
  "data": [
    {
      "organizationId": 12,
      "organizationName": "Example Org",
      "targetRoot": "example.com",
      "scanId": 81,
      "createdAt": "2026-11-05T10:00:00.000Z"
    }
  ]
}
````

type DashboardResponse = ScanReport | null; // GET /api/scan/last
type DeltaResponse = ApiResult<ScanReport>; // GET /api/scan
type IpGroupsResponse = ApiResult<ScanIpGroups>; // GET /api/scan/ips
type IpHostsResponse = ApiResult<ScanReport>; // GET /api/scan/ip/hosts

```

The dashboard endpoint returns `ScanReport` directly. Delta and both IP endpoints wrap the result in `ApiResult`. `ScanReport.filters` contains scan-wide, distinct options, independent of the current page and selected filters: `httpStatus` includes `0` when the scan has hosts with no HTTP response; `Ports` contains observed ports; `ASN` contains observed ASNs; and `webTechStack` contains server and detected HTTP stack labels (including versions where available). For example, the frontend can populate its controls from `response.data.filters` on delta, or directly from the dashboard response. In `ScanIpGroups`, `subdomainCount` is the number of unique hosts with that IP after filters; groups are sorted by that count descending, then IP ascending. The IP detail report's `totalHosts` counts matching hosts for that IP. All data and totals are scoped to the authenticated tenant.
```
