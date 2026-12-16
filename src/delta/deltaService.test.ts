import { describe, expect, it } from "bun:test";
import { computeTargetChanges } from "./deltaService";
import type { DeltaTargetSnapshot } from "./deltaRepositorio";

const completeTarget = (overrides: Partial<DeltaTargetSnapshot> = {}): DeltaTargetSnapshot => ({
  host: "api.example.com",
  scan_status: "DONE",
  analysis_phase: 3,
  analysis_state: "complete",
  ip: "192.0.2.10",
  status_code: 200,
  webserver: "nginx",
  app_status: 1,
  title: "API",
  cdn: 0,
  infra_type: 1,
  hsts: 1,
  csp: 1,
  xfo: 1,
  nosniff: 1,
  asn: "AS64500",
  asn_owner: "Example Network",
  country: "AR",
  iscloud: 0,
  isproxy: 0,
  hosting: 0,
  org: "Example",
  asname: "EXAMPLE",
  region: "Buenos Aires",
  reverse: "edge.example.net",
  ports: [{ port: 443, protocol: 6, transport: 6, service: "https", version: "nginx" }],
  http_stack: [{ name: "Next.js", version: "15.0.0" }],
  vulnerabilities: [],
  ...overrides,
});

describe("computeTargetChanges", () => {
  it("records a port inventory change", () => {
    const previous = completeTarget();
    const current = completeTarget({
      ports: [
        { port: 443, protocol: 6, transport: 6, service: "https", version: "nginx" },
        { port: 8443, protocol: 6, transport: 6, service: "https-alt", version: "unknown" },
      ],
    });

    const changes = computeTargetChanges([current], [previous]);
    expect(changes.some((change) => change.field === "ports" && change.changeType === 3)).toBe(
      true,
    );
  });

  it("records a detected technology and version change", () => {
    const previous = completeTarget();
    const current = completeTarget({
      http_stack: [{ name: "Next.js", version: "16.0.0" }],
    });

    const changes = computeTargetChanges([current], [previous]);
    expect(changes.some((change) => change.field === "http_stack" && change.changeType === 3)).toBe(
      true,
    );
  });

  it("records vulnerability inventory changes", () => {
    const previous = completeTarget();
    const current = completeTarget({
      vulnerabilities: [{ cveId: "CVE-2026-1234", severity: "HIGH", score: 8.1 }],
    });

    const changes = computeTargetChanges([current], [previous]);
    expect(
      changes.some((change) => change.field === "vulnerabilities" && change.changeType === 3),
    ).toBe(true);
  });

  it("records security header changes", () => {
    const previous = completeTarget();
    const current = completeTarget({ csp: 0 });

    const changes = computeTargetChanges([current], [previous]);
    expect(changes.some((change) => change.field === "csp" && change.changeType === 3)).toBe(true);
  });

  it("records a scalar value becoming unavailable after a complete phase-two observation", () => {
    const previous = completeTarget({ title: "API" });
    const current = completeTarget({ title: null });

    const changes = computeTargetChanges([current], [previous]);
    expect(changes.some((change) => change.field === "title" && change.changeType === 3)).toBe(
      true,
    );
  });

  it("does not compare scalar fields when the current observation failed", () => {
    const previous = completeTarget({ ip: "192.0.2.10", title: "API", csp: 1 });
    const current = completeTarget({
      analysis_state: "failed",
      ip: null,
      title: null,
      csp: null,
    });

    expect(computeTargetChanges([current], [previous])).toEqual([]);
  });

  it("records infrastructure metadata changes when both observations are known", () => {
    const previous = completeTarget({ asn: "AS64500" });
    const current = completeTarget({ asn: "AS64501" });

    const changes = computeTargetChanges([current], [previous]);
    expect(
      changes.some((change) => change.field === "asn" && change.changeType === 3),
    ).toBe(true);
  });

  it("does not report collection changes when phase 3 is incomplete", () => {
    const previous = completeTarget();
    const current = completeTarget({
      analysis_state: "failed",
      ports: [],
      http_stack: [],
      vulnerabilities: [],
    });

    expect(computeTargetChanges([current], [previous])).toEqual([]);
  });

  it("does not report equivalent collections with a different row order", () => {
    const current = completeTarget({
      ports: [
        { port: 8443, protocol: 6, transport: 6, service: "https-alt", version: "unknown" },
        { port: 443, protocol: 6, transport: 6, service: "https", version: "nginx" },
      ],
      http_stack: [
        { name: "WordPress", version: "6.0" },
        { name: "Next.js", version: "15.0.0" },
      ],
    });
    const previous = completeTarget({
      ports: [
        { port: 443, protocol: 6, transport: 6, service: "https", version: "nginx" },
        { port: 8443, protocol: 6, transport: 6, service: "https-alt", version: "unknown" },
      ],
      http_stack: [
        { name: "Next.js", version: "15.0.0" },
        { name: "WordPress", version: "6.0" },
      ],
    });

    expect(computeTargetChanges([current], [previous])).toEqual([]);
  });

  it("does not report removed hosts when the current inventory is incomplete", () => {
    const previous = completeTarget();
    expect(computeTargetChanges([], [previous], false)).toEqual([]);
  });

  it("reports removed hosts when the current inventory is complete", () => {
    const previous = completeTarget();
    expect(computeTargetChanges([], [previous], true)).toEqual([
      { host: previous.host, changeType: 2, field: null, oldValue: null, newValue: null },
    ]);
  });
});
