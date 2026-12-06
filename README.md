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

# Radar API — Architecture and Business Logic

## 1. What is Radar API?

Radar API is the backend responsible for receiving, storing, interpreting, and exposing the information collected by Radar's scanning engine.

It acts as the boundary between raw reconnaissance data and the information consumed by the dashboard.

The API is not just a CRUD layer. It also handles:

- Scan lifecycle and processing events.
- Asset normalization and persistence.
- Infrastructure and HTTP intelligence.
- Contextual risk classification.
- Vulnerability intelligence data.
- Scan history and change tracking.
- Tenant, organization, user, and access management.

The API receives information from the scanner, applies the backend's domain logic, and exposes the resulting data through authenticated endpoints.

## 2. Main architecture

The application is divided into domain-oriented modules.

| Module          | Responsibility                                                                     |
| --------------- | ---------------------------------------------------------------------------------- |
| `users`         | Authentication, user accounts, sessions, and user-related operations.              |
| `organizations` | Organization management, membership, invitations, and domain ownership.            |
| `scanner`       | Scan initiation, scanner events, webhook processing, asset data, and scan reports. |
| `delta`         | Historical scan comparison and change-related analytics.                           |
| `composition`   | Application wiring, dependency composition, and route aggregation.                 |

The main application entry point is `server.ts`.

It initializes the database, creates the main router, and starts the Bun HTTP server. The main router combines the routers provided by the individual modules.

## 3. Data flow

At a high level, the system follows this flow:

1. A user requests a scan through the API.
2. The API validates the request and its authorization context.
3. The scanning engine performs reconnaissance and technical analysis.
4. The scanner sends processing events and results to the API through the webhook integration.
5. The API processes and persists the received information.
6. The dashboard retrieves scan results, infrastructure information, and historical data through API endpoints.

The scanner is responsible for collecting technical evidence. The API is responsible for managing that information and applying backend business logic.

### Scanner events

The API defines contracts for scanner events, including:

- `EventSubdomainAnalisys`: carries analyzed target information.
- `EventPhaseEnd`: indicates that a scan phase has completed.
- `RadarWebhookRequest`: represents the webhook envelope received by the API.

The target contract also includes analysis metadata:

| Field                 | Meaning                                                          |
| --------------------- | ---------------------------------------------------------------- |
| `analysis_phase`      | Analysis phase associated with the target (`2` or `3`).          |
| `analysis_state`      | Whether the analysis is `partial`, `complete`, or `failed`.      |
| `analysis_confidence` | Confidence level: `low`, `medium`, or `high`.                    |
| `evidence`            | Indicates which sources contributed information to the analysis. |

These fields describe the state and provenance of the analysis. They should not be interpreted as risk levels.

## 4. The asset data model

`AnalyzedTarget` is the central target contract defined in `src/types.ts`.

It combines several types of information about an asset:

- **Identity:** hostname, URL, IP address, and scan identifiers.
- **DNS and infrastructure:** resolved IP, ASN, organization, hosting, proxy, and geographic information.
- **HTTP intelligence:** response status, protocol, security headers, cookies, and request attempts.
- **Technology fingerprinting:** detected server and HTTP stack.
- **Network exposure:** open ports and detected services.
- **Vulnerability intelligence:** reported findings returned by the vulnerability search integration.
- **Analysis metadata:** phase, state, confidence, and evidence.
- **Classification:** priority, infrastructure type, and action fields.

The same central model is reused by the scanner-facing contracts and persistence-related types. `SavedAnalyzedTarget` extends the analyzed target with persistence and report information.

### Important distinction: infrastructure vs. HTTP observations

An IP address and an HTTP response do not describe the same scope of information.

Infrastructure intelligence can be associated with an IP address and may be relevant to multiple hosts sharing that IP.

HTTP observations are host-specific. Different hostnames can share an IP while serving different applications, virtual hosts, redirects, status codes, or responses.

**Sharing an IP must not be treated as proof that two hosts have the same HTTP behavior.**

When propagating information between assets, the API must preserve the scope of each observation. Historical comparisons must not interpret copied or incorrectly propagated data as a real change.

## 5. Risk classification

Radar uses contextual classification to estimate the risk associated with an exposed asset.

The main entry points are:

- `buildRiskContext()`
- `calculateRiskTotal()`
- `calculatePriority()`

Located under `src/scanner/domain/heuristics/`.

### Risk context

`buildRiskContext()` transforms an analyzed target into a structured context.

It combines four areas:

| Area         | What it evaluates                                                                      |
| ------------ | -------------------------------------------------------------------------------------- |
| Impact       | Business or functional significance inferred from the hostname and asset context.      |
| Exposure     | Publicly exposed ports and services.                                                   |
| Availability | Whether the host returned an observable HTTP response.                                 |
| Weakness     | Observable technical weaknesses, security headers, and server fingerprint information. |

The context also preserves supporting information such as detected technologies, open ports, vulnerabilities, analysis state, and evidence.

### Risk calculation

`calculateRiskTotal()` evaluates the asset profile through four scoring blocks:

1. **Network exposure:** exposed data services, remote access, DevOps services, internal services, and other open ports.
2. **Asset impact:** administrative, financial, government, database, and production-related identity signals.
3. **Web exposure:** HTTP response availability, HTTPS, security headers, application signals, and exposed server version information.
4. **Correlated risk:** combinations of signals that can increase the relevance of an exposure.

The resulting value is normalized to a range from 0 to 100.

This value represents a contextual risk temperature. It is **not a probability of compromise or a percentage of certainty**.

### Priority mapping

`calculatePriority()` converts the calculated risk temperature into the priority classification:

| Risk temperature | Priority |
| ---------------- | -------- |
| 75–100           | Critical |
| 45–74            | High     |
| 20–44            | Medium   |
| 0–19             | Low      |

The function returns the corresponding `SENSORS.PRIORITY` value, not the temperature itself.

### Important limitations

Risk classification is based on observable evidence and inferred context.

For example:

- A hostname containing an administrative keyword is an indicator, not proof that the service is an administration panel.
- An exposed server version is technical information, not proof of a vulnerability.
- Missing security headers are relevant weaknesses, but their absence alone does not establish a critical security incident.
- An unavailable HTTP response must not be interpreted as proof that the asset is safe.

Vulnerability Intelligence is currently separate from the contextual risk classifier. The presence of vulnerability results in `AnalyzedTarget` does not mean those results contribute to `calculateRiskTotal()`.

A reported vulnerability for a detected version must not automatically be described as a confirmed, exploitable vulnerability. Distribution-specific patches and backported fixes can change the actual security status.

## 6. Scan history and delta

Radar exposes scan history and comparison functionality through the scanner and delta modules.

The current domain types define three change categories:

| Change type | Meaning                                                        |
| ----------- | -------------------------------------------------------------- |
| `ADDED`     | An asset or observed property appeared in the comparison.      |
| `REMOVED`   | An asset or observed property disappeared from the comparison. |
| `MUTATION`  | An existing asset or observed property changed.                |

The scanner module exposes scan-specific data, while the delta module exposes historical and custom comparison endpoints.

Historical data must represent changes observed between scans, not incidental differences introduced by data enrichment, propagation, or serialization.

The exact comparison algorithm, observation identity rules, and treatment of incomplete scans should be documented alongside the delta implementation. They are important domain rules and should not be inferred solely from the API response format.

## 7. Tenants, organizations, and authorization

Radar separates the billing and user boundary from the organization boundary.

- A **tenant** represents the account and billing boundary.
- A **user** belongs to a tenant.
- An **organization** represents an asset ownership or operational boundary within the tenant.
- A user can have a different granted role in each organization.

The main domain types are:

- `TenantType`
- `GrantedRole`
- `PlanTier`
- `UserStatus`
- `UserRole`
- `AuthContext`
- `OrgAuthContext`

The organization membership roles include:

| Role               | General purpose                                 |
| ------------------ | ----------------------------------------------- |
| `internal_owner`   | Internal organization ownership and management. |
| `external_auditor` | External auditing access.                       |
| `viewer`           | Read-oriented access.                           |
| `banned`           | Explicitly restricted membership.               |

The API uses the authenticated context to identify the tenant and user. Scan access is also scoped according to the scan and organization permissions.

Authorization should always be evaluated at the backend boundary. Hiding information in the dashboard is not a substitute for enforcing access restrictions in the API.

## 8. Vulnerability intelligence

The central target model includes a `vulnerabilities` collection.

The current `SearchSploitResult` contract contains:

- `Title`
- `Path`

This information represents vulnerability intelligence associated with the detected technology.

It should be kept conceptually separate from:

- Confirmed vulnerability status.
- Exploitability.
- Evidence of active compromise.
- Contextual asset risk.

A version match or search result is an indicator that requires interpretation. It must not be presented as proof that the deployed service is vulnerable.

## 9. Where to start reading the code

When returning to the project, these files provide a useful starting point:

| File                                                     | Why it matters                                         |
| -------------------------------------------------------- | ------------------------------------------------------ |
| `server.ts`                                              | Application startup and server initialization.         |
| `src/composition/orchestrator.ts`                        | How the main application routes are assembled.         |
| `src/types.ts`                                           | Central domain contracts and data structures.          |
| `src/scanner/routes.ts`                                  | Scanner-related HTTP endpoints.                        |
| `src/delta/routes.ts`                                    | Delta-related HTTP endpoints.                          |
| `src/scanner/domain/heuristics/buildRiskContext.ts`      | How raw target data becomes a risk context.            |
| `src/scanner/domain/heuristics/calculatePriority.ts`     | How contextual risk becomes a priority classification. |
| `src/scanner/domain/heuristics/calculateExposure.ts`     | Network exposure classification.                       |
| `src/scanner/domain/heuristics/calculateImpact.ts`       | Business impact signals.                               |
| `src/scanner/domain/heuristics/calculateWeakness.ts`     | Technical weakness signals.                            |
| `src/scanner/domain/heuristics/calculateLifeOsServer.ts` | Availability and HTTP response interpretation.         |

## 10. Documentation principles

This README describes the domain and the main responsibilities of the API. It is not intended to replace code-level documentation.

When changing business logic, preserve these distinctions:

- Collection is not the same as interpretation.
- Infrastructure intelligence is not the same as host-specific HTTP evidence.
- Analysis completeness is not the same as risk.
- Risk temperature is not probability.
- A vulnerability intelligence match is not a confirmed vulnerability.
- A historical mutation must represent an actual observed change.

When a business rule changes, update this document so that the README remains a reliable entry point into the project.
