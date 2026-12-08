# Radar — Architecture Decision Records

This directory contains the architectural decisions governing Radar across its repositories.

These records preserve the reasoning behind architectural choices so that developers and coding agents do not mistake intentional design decisions for technical debt.

## Mandatory reading for contributors and coding agents

Before changing architecture, authentication, authorization, tenant handling, organization membership, persistence, deployment, or cross-repository contracts:

1. Read this index.
2. Read every Accepted ADR relevant to the affected code.
3. Check whether the current implementation matches the documented decision.
4. If code and an Accepted ADR disagree, stop and report the discrepancy. Do not silently change either side.
5. If a proposed change contradicts an Accepted ADR, propose a new ADR that supersedes the previous one.
6. Do not restore removed functionality merely because legacy types, database columns, comments, or UI remnants still exist.

An ADR records the reason for a decision, not just the implementation.

## Active decisions

| ADR                                             | Decision                                           | Status                             | Scope                               |
| ----------------------------------------------- | -------------------------------------------------- | ---------------------------------- | ----------------------------------- |
| [0001](0001-self-hosted-single-tenant-model.md) | Adopt a single-tenant self-hosted deployment model | Accepted — implementation baseline | API, frontend, worker, orchestrator |

## ADR lifecycle

- **Proposed:** awaiting explicit approval.
- **Accepted:** current architectural decision; implementation must respect it.
- **Rejected:** considered and explicitly not adopted.
- **Superseded:** replaced by a newer ADR. Preserve the original record.
- **Deprecated:** no longer applicable because the relevant functionality or context was removed.

## Rules for modifying decisions

- Never rewrite an accepted ADR to silently change its original intent.
- Create a new ADR when a decision changes materially.
- Update this index in the same change that creates, supersedes, or deprecates an ADR.
- Keep historical decisions available for context.
- Do not create ADRs for routine implementation details, formatting, or isolated bug fixes.

## Related repositories

The decisions in this directory apply across:

- `radar`: installation and deployment orchestrator.
- `radar-api`: authentication, authorization, persistence, API and scan orchestration.
- `radar-user-platform`: user interface and frontend API contracts.
- `radar-worker`: scan execution and event delivery.

The orchestrator repository is the canonical location for cross-repository architectural decisions.
