# Backend roadmap: shared Recommendations and REST-backed MCP

**Status:** Proposed  
**Target branch:** `dev`  
**Scope:** Backend architecture and implementation sequence. This document updates the intended design; it does not implement Recommendations or MCP.

## 1. Recommendations: extract the report's decision logic into a shared service

### Goal

The remediation priorities currently embedded in the PDF report must become a reusable domain capability, not PDF-specific presentation logic.

Implement a deterministic Recommendations service that can be consumed by the PDF renderer, REST API endpoints, the dashboard, and the future MCP adapter. The PDF should render recommendations produced by this service; it must not decide which recommendations exist, their priority, or their rationale.

### First step: audit the existing PDF logic

Inspect `src/scanner/domain/services/scanReportPdfService.ts` before extracting anything. The current implementation contains decision-making and presentation in the same module, and several inconsistencies need to be resolved:

- `globalRisk` is calculated from Critical/High CVE counts and the number of hosts exposing port 22.
- The executive summary nevertheless hardcodes the posture as **HIGH**, regardless of the calculated `globalRisk`.
- The summary claims widespread SSH exposure and missing HSTS without deriving those statements from the actual counts.
- The three remediation priorities are unconditional strings. SSH restrictions, HSTS/CSP remediation, and TLS redirection are printed even when the corresponding evidence is absent.
- The TLS-redirection recommendation must not be emitted unless the scan contains evidence that supports that condition. Verify whether the persisted report data currently contains such evidence.
- Vulnerability, port, and technology JSON parsing currently falls back on parse errors but relies on unchecked type assertions for the parsed structures. Validate the assumptions and malformed/legacy-data behavior as part of the audit.
- Define whether the CVE KPI represents vulnerability records, unique CVE identifiers, or affected asset/CVE pairs. Do not silently mix these counts.

These are audit findings from the current PDF service, not a proposed scoring policy. Confirm them with focused tests before changing behavior.

### Service boundaries

- Extract the recommendation rules and evidence evaluation into one deterministic, independently testable domain service.
- Keep PDF-specific layout, typography, pagination, and drawing in `ScanReportPdfService`.
- The shared service must accept the relevant observed scan/risk context and return structured recommendations. It must not query the database or depend on PDF types.
- Reuse the existing Risk Context Builder and CVE intelligence work; do not create a parallel risk-context implementation.
- Make recommendation rules versioned and explicit. A recommendation must include its affected asset or scope, evidence, applicability/confidence conditions, priority, rationale, and remediation guidance.
- A detected open port alone is not proof of a vulnerability. Interpret it in the context of the observed service, protocol, exposure, and supporting evidence.
- Do not present a technology/version-to-CVE match as a confirmed exploitable vulnerability.
- Missing or incomplete evidence must suppress or qualify a recommendation, not be converted into an assumed finding.
- The same scan context and rule version must produce the same output.

### Consumers

1. PDF report: render the shared service output; remove embedded remediation decisions and hardcoded posture claims.
2. REST API: expose the same recommendation result through an existing domain/API boundary, with tenant and organization authorization preserved.
3. Dashboard: consume the same result rather than reimplementing rules in the frontend.
4. MCP: expose the same recommendation result after the Recommendations service is available.

The first implementation milestone is the PDF audit plus service extraction. Do not build multiple consumers against an unstable recommendation contract.

## 2. MCP: a thin adapter over the existing REST API

### Architectural rule

MCP is another interface to the capabilities Radar already exposes. It is not a second backend.

The MCP layer must delegate to the existing controllers and preserve their current validation, authorization, tenant scoping, response semantics, and business logic. Reuse the existing controller instances through the application composition/container boundary.

**Do not introduce:**

- New MCP-specific controllers.
- New repositories or SQL queries.
- New business/domain services that duplicate REST behavior.
- A second implementation of scan authorization or tenant isolation.
- A scan execution path.

The MCP adapter may define MCP tool schemas, map tool arguments to the existing controller request shape, construct the authenticated context through the existing authentication/authorization path, invoke the existing controller, and translate its response into MCP output. It must not bypass the controller to query persistence directly.

If machine credentials are needed, resolve them into the same trusted user/tenant/organization authorization context used by REST. Do not trust tenant or organization identifiers supplied by the MCP caller as authorization claims.

### Initial read-only scope

Start with the dashboard's default scan view and scan detail by ID:

| MCP capability | Existing REST/controller behavior to reuse | Initial scope |
| --- | --- | --- |
| Dashboard/default scan data | `GET /api/scan/last` → `ScanController.getLastScan` | In |
| Scan detail by ID | `GET /api/scan?scanId=...` → `ScanController.getScanById` | In |
| Host detail by ID | `GET /api/scan/host?scanId=...` → `ScanController.getHostDetailById` | Candidate follow-up |
| Current active scan status | `GET /api/scan/current-active` → `ScanController.getCurrentActiveScan` | Candidate follow-up |
| Recommendations | Shared Recommendations service / its REST consumer | Add after Recommendations is implemented |

**Frontend contract check required:** the backend route marks `GET /api/scan/last` as the dashboard endpoint. However, the current organization dashboard loader in `radar-user-platform/app/(platform)/dashboard/[orgId]/dashboard-data.ts` obtains `last_scan_id` from the organization DTO and then calls `GET /api/scan?scanId=...`, in addition to Delta history/details. Before finalizing the first MCP tool contract, confirm which path is the canonical default dashboard experience and mirror the actual frontend contract rather than inventing a parallel payload.

The first MCP milestone should remain small: default dashboard scan data and scan detail by ID. Add host detail or current scan status only if the dashboard/agent workflow needs them.

### Explicitly excluded

- Starting scans (`POST /api/scan` / `ScanController.startScan`).
- Cancelling, retrying, or otherwise mutating scan execution.
- Fuzzing or any active operation.
- Any MCP tool that accepts an arbitrary tenant/organization ID without resolving and enforcing the caller's authorized scope.

### Security and contract requirements

- Reuse the REST authorization context and role/tenant boundaries.
- Validate MCP arguments with schemas and apply bounded pagination/result sizes and execution limits.
- Return the existing controller data as structured MCP content; do not silently reshape business semantics.
- Preserve source identifiers and timestamps where the existing response provides them.
- Test discovery and invocation, malformed arguments, unauthenticated calls, insufficient roles, cross-tenant access, controller errors, and bounded output.
- Document transport, client configuration, credential handling, and the read-only tool list.

## 3. Implementation sequence

1. Audit PDF decision logic and add tests for the currently observed inconsistencies.
2. Complete CVE intelligence integration in the existing Risk Context Builder, with deterministic and bounded scoring.
3. Extract the shared deterministic Recommendations service; make the PDF consume it.
4. Confirm the frontend's canonical dashboard scan contract and document the exact existing controller methods to reuse.
5. Implement the read-only MCP adapter for dashboard/default scan data and scan detail by ID. Do not add scan execution.
6. Add optional read-only tools only when a concrete consumer requires them.

## 4. Non-goals for this roadmap update

- Rewriting existing REST controllers or their repository/service/query paths.
- Introducing a second recommendation engine for PDF, dashboard, or MCP.
- Making Recommendations depend on LLM output.
- Expanding MCP into a general-purpose scan orchestration interface.
- Changing Radar's self-hosted, single-tenant-per-install product model.
