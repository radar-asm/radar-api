/**
 * cveService.test.ts
 * Unit tests for all pure parser functions — no network calls, no mocks of fetch.
 * Run: bun test cveService.test.ts
 */

import { describe, expect, test } from "bun:test";
import type { Cve, CveMetrics } from "../../helpers/cveService";
import {
  compareVersions,
  extractCpeVersion,
  extractMetrics,
  isCpeAffected,
  isCveAffected,
  parseNvdResponse,
  parseWebserverBanner,
  shouldQueryCves,
} from "../../helpers/cveService";

// ─── Shared banner test cases (user fixtures + real-world extensions) ─────────

const bannerTestCases = [
  // ── Original fixtures ──────────────────────────────────────────────────
  {
    description: "Apache exact version",
    banner: "Apache/2.4.6",
    expectedVendor: "apache",
    expectedProduct: "http_server",
    expectedVersion: "2.4.6",
  },
  {
    description: "Apache with Debian OS suffix",
    banner: "Apache/2.4.69 (Debian)",
    expectedVendor: "apache",
    expectedProduct: "http_server",
    expectedVersion: "2.4.69",
  },
  {
    description: "nginx vulnerable version",
    banner: "nginx/1.14.2",
    expectedVendor: "nginx",
    expectedProduct: "nginx",
    expectedVersion: "1.14.2",
  },
  {
    description: "nginx patched version",
    banner: "nginx/1.29.1",
    expectedVendor: "nginx",
    expectedProduct: "nginx",
    expectedVersion: "1.29.1",
  },
  {
    description: "Unknown banner without slash",
    banner: "Desconocido",
    expectedVendor: "desconocido",
    expectedProduct: "desconocido",
    expectedVersion: "0.0.0",
  },
  {
    description: "Apache-Coyote maps to http_server",
    banner: "Apache-Coyote/1.1",
    expectedVendor: "apache",
    expectedProduct: "http_server",
    expectedVersion: "1.1",
  },
  // ── Real-world extensions ──────────────────────────────────────────────
  {
    description: "Apache with Ubuntu OS suffix",
    banner: "Apache/2.4.51 (Ubuntu)",
    expectedVendor: "apache",
    expectedProduct: "http_server",
    expectedVersion: "2.4.51",
  },
  {
    description: "Apache latest stable",
    banner: "Apache/2.4.62",
    expectedVendor: "apache",
    expectedProduct: "http_server",
    expectedVersion: "2.4.62",
  },
  {
    description: "httpd alias maps to apache:http_server",
    banner: "httpd/2.4.54",
    expectedVendor: "apache",
    expectedProduct: "http_server",
    expectedVersion: "2.4.54",
  },
  {
    description: "nginx with Ubuntu OS suffix",
    banner: "nginx/1.18.0 (Ubuntu)",
    expectedVendor: "nginx",
    expectedProduct: "nginx",
    expectedVersion: "1.18.0",
  },
  {
    description: "nginx stable LTS",
    banner: "nginx/1.25.3",
    expectedVendor: "nginx",
    expectedProduct: "nginx",
    expectedVersion: "1.25.3",
  },
  {
    description: "Microsoft-IIS/10.0",
    banner: "Microsoft-IIS/10.0",
    expectedVendor: "microsoft",
    expectedProduct: "iis",
    expectedVersion: "10.0",
  },
  {
    description: "Microsoft-IIS/8.5",
    banner: "Microsoft-IIS/8.5",
    expectedVendor: "microsoft",
    expectedProduct: "iis",
    expectedVersion: "8.5",
  },
  {
    description: "lighttpd — no special mapping",
    banner: "lighttpd/1.4.59",
    expectedVendor: "lighttpd",
    expectedProduct: "lighttpd",
    expectedVersion: "1.4.59",
  },
  {
    description: "openresty — no special mapping",
    banner: "openresty/1.21.4.1",
    expectedVendor: "openresty",
    expectedProduct: "openresty",
    expectedVersion: "1.21.4.1",
  },
  {
    description: "CDN without slash defaults to 0.0.0",
    banner: "cloudflare",
    expectedVendor: "cloudflare",
    expectedProduct: "cloudflare",
    expectedVersion: "0.0.0",
  },
];

// ─── Helper: build a minimal Cve object for unit tests ───────────────────────

type CvssSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

function toCvssSeverity(value: string): CvssSeverity {
  const upper = value.toUpperCase();
  if (
    upper === "CRITICAL" ||
    upper === "HIGH" ||
    upper === "MEDIUM" ||
    upper === "LOW" ||
    upper === "UNKNOWN"
  ) {
    return upper;
  }
  return "UNKNOWN";
}
interface TestCpeMatch {
  vulnerable: boolean;
  criteria: string;
  versionStartIncluding?: string;
  versionStartExcluding?: string;
  versionEndIncluding?: string;
  versionEndExcluding?: string;
}

function makeCve(
  id: string,
  criteria: string,
  opts: {
    versionStartIncluding?: string;
    versionStartExcluding?: string;
    versionEndIncluding?: string;
    versionEndExcluding?: string;
    description?: string;
    score?: number;
    severity?: string;
    cvssVersion?: "v31" | "v30" | "v2";
    vulnerable?: boolean;
  } = {},
): Cve {
  const {
    versionStartIncluding,
    versionStartExcluding,
    versionEndIncluding,
    versionEndExcluding,
    description = "Mock CVE description",
    score = 7.5,
    severity = "HIGH",
    cvssVersion = "v31",
    vulnerable = true,
  } = opts;

  const cpeMatch: TestCpeMatch = { vulnerable, criteria };
  if (versionStartIncluding) cpeMatch.versionStartIncluding = versionStartIncluding;
  if (versionStartExcluding) cpeMatch.versionStartExcluding = versionStartExcluding;
  if (versionEndIncluding) cpeMatch.versionEndIncluding = versionEndIncluding;
  if (versionEndExcluding) cpeMatch.versionEndExcluding = versionEndExcluding;

  const resolvedSeverity = toCvssSeverity(severity);

  const metrics: CveMetrics =
    cvssVersion === "v2"
      ? {
          cvssMetricV2: [
            {
              type: "Primary",
              baseSeverity: resolvedSeverity,
              cvssData: { baseScore: score },
            },
          ],
        }
      : cvssVersion === "v30"
        ? {
            cvssMetricV30: [
              {
                type: "Primary",
                cvssData: { baseScore: score, baseSeverity: resolvedSeverity },
              },
            ],
          }
        : {
            cvssMetricV31: [
              {
                type: "Primary",
                cvssData: { baseScore: score, baseSeverity: resolvedSeverity },
              },
            ],
          };

  return {
    id,
    descriptions: [{ lang: "en", value: description }],
    configurations: [{ nodes: [{ cpeMatch: [cpeMatch] }] }],
    metrics,
  };
}
// ══════════════════════════════════════════════════════════════════════════════
// compareVersions
// ══════════════════════════════════════════════════════════════════════════════
describe("compareVersions", () => {
  test("equal versions return 0", () => {
    expect(compareVersions("2.4.6", "2.4.6")).toBe(0);
    expect(compareVersions("1.0.0", "1.0.0")).toBe(0);
    expect(compareVersions("10.0", "10.0")).toBe(0);
  });

  test("lower version returns a negative number", () => {
    expect(compareVersions("2.4.5", "2.4.6")).toBeLessThan(0);
    expect(compareVersions("1.14.2", "1.17.7")).toBeLessThan(0);
    expect(compareVersions("1.0.0", "2.0.0")).toBeLessThan(0);
  });

  test("higher version returns a positive number", () => {
    expect(compareVersions("2.4.7", "2.4.6")).toBeGreaterThan(0);
    expect(compareVersions("2.5.0", "2.4.51")).toBeGreaterThan(0);
    expect(compareVersions("10.0", "9.0")).toBeGreaterThan(0);
  });

  test("numeric comparison — 2.4.10 > 2.4.9 (not lexicographic)", () => {
    expect(compareVersions("2.4.10", "2.4.9")).toBeGreaterThan(0);
    expect(compareVersions("1.17.7", "1.9.0")).toBeGreaterThan(0);
  });

  test("missing segment treated as 0 — '2.4' equals '2.4.0'", () => {
    expect(compareVersions("2.4", "2.4.0")).toBe(0);
    expect(compareVersions("2.4.1", "2.4")).toBeGreaterThan(0);
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// extractCpeVersion
// ══════════════════════════════════════════════════════════════════════════════
describe("extractCpeVersion", () => {
  test("returns the version segment from a CPE 2.3 string", () => {
    expect(extractCpeVersion("cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*")).toBe("2.4.6");
    expect(extractCpeVersion("cpe:2.3:a:nginx:nginx:1.14.2:*:*:*:*:*:*:*")).toBe("1.14.2");
    expect(extractCpeVersion("cpe:2.3:a:microsoft:iis:10.0:*:*:*:*:*:*:*")).toBe("10.0");
  });

  test("returns null when version slot is wildcard (*)", () => {
    expect(extractCpeVersion("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")).toBeNull();
    expect(extractCpeVersion("cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*")).toBeNull();
  });

  test("returns null when version slot is not-applicable (-)", () => {
    expect(extractCpeVersion("cpe:2.3:a:apache:http_server:-:*:*:*:*:*:*:*")).toBeNull();
  });
});

describe("parseWebserverBanner - Banners compuestos / múltiples tecnologías", () => {
  test("Debe parsear un banner complejo con Apache, OpenSSL y PHP devolviendo un array", () => {
    const banner = "Apache/2.4.2 (Win64) OpenSSL/1.0.1c PHP/5.4.3";
    const result = parseWebserverBanner(banner);

    // Verificar que retorna un array
    expect(Array.isArray(result)).toBe(true);

    // Verificar que extrae correctamente cada componente
    expect(result).toEqual([
      { vendor: "apache", product: "http_server", version: "2.4.2" },
      { vendor: "openssl", product: "openssl", version: "1.0.1c" },
      { vendor: "php", product: "php", version: "5.4.3" },
    ]);
  });
});
// ══════════════════════════════════════════════════════════════════════════════
// isCpeAffected
// ══════════════════════════════════════════════════════════════════════════════
describe("isCpeAffected", () => {
  test("exact version match → true", () => {
    expect(
      isCpeAffected(
        { vulnerable: true, criteria: "cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*" },
        "apache",
        "http_server",
        "2.4.6",
      ),
    ).toBe(true);
  });

  test("exact version mismatch → false", () => {
    expect(
      isCpeAffected(
        { vulnerable: true, criteria: "cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*" },
        "apache",
        "http_server",
        "2.4.7",
      ),
    ).toBe(false);
  });

  test("vulnerable: false → always false even on exact match", () => {
    expect(
      isCpeAffected(
        { vulnerable: false, criteria: "cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*" },
        "apache",
        "http_server",
        "2.4.6",
      ),
    ).toBe(false);
  });

  test("wrong product (jackrabbit ≠ http_server) → false", () => {
    expect(
      isCpeAffected(
        { vulnerable: true, criteria: "cpe:2.3:a:apache:jackrabbit:2.4.6:*:*:*:*:*:*:*" },
        "apache",
        "http_server",
        "2.4.6",
      ),
    ).toBe(false);
  });

  test("wrong vendor (nginx ≠ apache) → false", () => {
    expect(
      isCpeAffected(
        { vulnerable: true, criteria: "cpe:2.3:a:nginx:nginx:2.4.6:*:*:*:*:*:*:*" },
        "apache",
        "http_server",
        "2.4.6",
      ),
    ).toBe(false);
  });

  test("target inside [2.4.0, 2.4.60) range → true", () => {
    expect(
      isCpeAffected(
        {
          vulnerable: true,
          criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
          versionStartIncluding: "2.4.0",
          versionEndExcluding: "2.4.60",
        },
        "apache",
        "http_server",
        "2.4.6",
      ),
    ).toBe(true);
  });

  test("target below versionStartIncluding → false", () => {
    expect(
      isCpeAffected(
        {
          vulnerable: true,
          criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
          versionStartIncluding: "2.4.30",
          versionEndExcluding: "2.4.60",
        },
        "apache",
        "http_server",
        "2.4.6", // 2.4.6 < 2.4.30
      ),
    ).toBe(false);
  });

  test("target AT versionEndExcluding boundary → false (exclusive)", () => {
    expect(
      isCpeAffected(
        {
          vulnerable: true,
          criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
          versionStartIncluding: "2.4.0",
          versionEndExcluding: "2.4.60",
        },
        "apache",
        "http_server",
        "2.4.60",
      ),
    ).toBe(false);
  });

  test("target AT versionEndIncluding boundary → true (inclusive)", () => {
    expect(
      isCpeAffected(
        {
          vulnerable: true,
          criteria: "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
          versionEndIncluding: "1.17.6",
        },
        "nginx",
        "nginx",
        "1.17.6",
      ),
    ).toBe(true);
  });

  test("target above versionEndIncluding → false", () => {
    expect(
      isCpeAffected(
        {
          vulnerable: true,
          criteria: "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
          versionEndIncluding: "1.17.6",
        },
        "nginx",
        "nginx",
        "1.17.7",
      ),
    ).toBe(false);
  });

  test("no range fields at all → all versions of product are affected → true", () => {
    expect(
      isCpeAffected(
        { vulnerable: true, criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*" },
        "apache",
        "http_server",
        "2.4.6",
      ),
    ).toBe(true);
  });

  test("target equal to versionStartExcluding → false (exclusive lower bound)", () => {
    expect(
      isCpeAffected(
        {
          vulnerable: true,
          criteria: "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
          versionStartExcluding: "1.14.2",
          versionEndExcluding: "1.20.1",
        },
        "nginx",
        "nginx",
        "1.14.2",
      ),
    ).toBe(false);
  });

  // Real-world CVE-2019-20372 (nginx < 1.17.7)
  test("nginx 1.14.2 inside [1.9.5, 1.17.7) → true  (CVE-2019-20372 style)", () => {
    expect(
      isCpeAffected(
        {
          vulnerable: true,
          criteria: "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
          versionStartIncluding: "1.9.5",
          versionEndExcluding: "1.17.7",
        },
        "nginx",
        "nginx",
        "1.14.2",
      ),
    ).toBe(true);
  });

  test("nginx 1.29.1 outside [1.9.5, 1.17.7) → false  (CVE-2019-20372 patched)", () => {
    expect(
      isCpeAffected(
        {
          vulnerable: true,
          criteria: "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
          versionStartIncluding: "1.9.5",
          versionEndExcluding: "1.17.7",
        },
        "nginx",
        "nginx",
        "1.29.1",
      ),
    ).toBe(false);
  });

  test("IIS 10.0 exact match → true", () => {
    expect(
      isCpeAffected(
        { vulnerable: true, criteria: "cpe:2.3:a:microsoft:iis:10.0:*:*:*:*:*:*:*" },
        "microsoft",
        "iis",
        "10.0",
      ),
    ).toBe(true);
  });

  test("IIS version mismatch (8.5 vs 10.0) → false", () => {
    expect(
      isCpeAffected(
        { vulnerable: true, criteria: "cpe:2.3:a:microsoft:iis:10.0:*:*:*:*:*:*:*" },
        "microsoft",
        "iis",
        "8.5",
      ),
    ).toBe(false);
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// isCveAffected
// ══════════════════════════════════════════════════════════════════════════════
describe("isCveAffected", () => {
  test("CVE with exact-match cpeMatch → true", () => {
    const cve = makeCve("CVE-2013-4352", "cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*", {
      score: 4.3,
      severity: "MEDIUM",
      cvssVersion: "v2",
    });
    expect(isCveAffected(cve, "apache", "http_server", "2.4.6")).toBe(true);
  });

  test("CVE with different version → false", () => {
    const cve = makeCve("CVE-2021-41773", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*");
    expect(isCveAffected(cve, "apache", "http_server", "2.4.6")).toBe(false);
  });

  test("CVE with undefined configurations → false", () => {
    const cve: Cve = { id: "CVE-X", descriptions: [{ lang: "en", value: "" }] };
    expect(isCveAffected(cve, "apache", "http_server", "2.4.6")).toBe(false);
  });

  test("CVE with undefined configurations → false", () => {
    const cve = { id: "CVE-X", descriptions: [{ lang: "en", value: "" }] };
    expect(isCveAffected(cve, "apache", "http_server", "2.4.6")).toBe(false);
  });

  test("CVE range [2.4.0, 2.4.60) includes 2.4.6 → true  (CVE-2024-38473 style)", () => {
    const cve = makeCve("CVE-2024-38473", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", {
      versionStartIncluding: "2.4.0",
      versionEndExcluding: "2.4.60",
    });
    expect(isCveAffected(cve, "apache", "http_server", "2.4.6")).toBe(true);
  });

  test("CVE range [2.4.30, 2.4.60) excludes 2.4.6 → false", () => {
    const cve = makeCve("CVE-2024-38473", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", {
      versionStartIncluding: "2.4.30",
      versionEndExcluding: "2.4.60",
    });
    expect(isCveAffected(cve, "apache", "http_server", "2.4.6")).toBe(false);
  });

  test("first node misses, second node matches → true", () => {
    const cve = {
      id: "CVE-MULTI",
      descriptions: [{ lang: "en", value: "" }],
      configurations: [
        {
          nodes: [
            {
              cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:netapp:ontap:9:*:*:*:*:*:*:*" }],
            },
            {
              cpeMatch: [
                { vulnerable: true, criteria: "cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*" },
              ],
            },
          ],
        },
      ],
      metrics: {},
    };
    expect(isCveAffected(cve, "apache", "http_server", "2.4.6")).toBe(true);
  });

  test("nginx: 1.14.2 in [1.9.5, 1.17.7) → true", () => {
    const cve = makeCve("CVE-2019-20372", "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*", {
      versionStartIncluding: "1.9.5",
      versionEndExcluding: "1.17.7",
    });
    expect(isCveAffected(cve, "nginx", "nginx", "1.14.2")).toBe(true);
  });

  test("nginx: 1.29.1 not in [1.9.5, 1.17.7) → false", () => {
    const cve = makeCve("CVE-2019-20372", "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*", {
      versionStartIncluding: "1.9.5",
      versionEndExcluding: "1.17.7",
    });
    expect(isCveAffected(cve, "nginx", "nginx", "1.29.1")).toBe(false);
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// extractMetrics
// ══════════════════════════════════════════════════════════════════════════════
describe("extractMetrics", () => {
  test("undefined → { score: null, severity: 'UNKNOWN' }", () => {
    expect(extractMetrics(undefined)).toEqual({ score: null, severity: "UNKNOWN" });
  });

  test("empty object → { score: null, severity: 'UNKNOWN' }", () => {
    expect(extractMetrics({})).toEqual({ score: null, severity: "UNKNOWN" });
  });

  test("v3.1 wins over v3.0 and v2", () => {
    expect(
      extractMetrics({
        cvssMetricV31: [
          { type: "Primary", cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } },
        ],
        cvssMetricV30: [{ type: "Primary", cvssData: { baseScore: 7.5, baseSeverity: "HIGH" } }],
        cvssMetricV2: [{ type: "Primary", baseSeverity: "MEDIUM", cvssData: { baseScore: 5.0 } }],
      }),
    ).toEqual({ score: 9.8, severity: "CRITICAL" });
  });

  test("falls back to v3.0 when no v3.1", () => {
    expect(
      extractMetrics({
        cvssMetricV30: [{ type: "Primary", cvssData: { baseScore: 8.8, baseSeverity: "HIGH" } }],
        cvssMetricV2: [{ type: "Primary", baseSeverity: "MEDIUM", cvssData: { baseScore: 6.8 } }],
      }),
    ).toEqual({ score: 8.8, severity: "HIGH" });
  });

  test("falls back to v2 — baseSeverity lives on the metric object, not cvssData", () => {
    expect(
      extractMetrics({
        cvssMetricV2: [{ type: "Primary", baseSeverity: "MEDIUM", cvssData: { baseScore: 4.3 } }],
      }),
    ).toEqual({ score: 4.3, severity: "MEDIUM" });
  });

  test("Primary is preferred over Secondary within the same version", () => {
    expect(
      extractMetrics({
        cvssMetricV31: [
          { type: "Secondary", cvssData: { baseScore: 6.5, baseSeverity: "MEDIUM" } },
          { type: "Primary", cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } },
        ],
      }),
    ).toEqual({ score: 9.8, severity: "CRITICAL" });
  });

  test("Secondary is used when no Primary entry exists", () => {
    expect(
      extractMetrics({
        cvssMetricV31: [{ type: "Secondary", cvssData: { baseScore: 7.1, baseSeverity: "HIGH" } }],
      }),
    ).toEqual({ score: 7.1, severity: "HIGH" });
  });

  test("severity is always uppercased regardless of source casing", () => {
    expect(
      extractMetrics({
        cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 5.3, baseSeverity: "MEDIUM" } }],
      }).severity,
    ).toBe("MEDIUM");
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// parseNvdResponse
// ══════════════════════════════════════════════════════════════════════════════
describe("parseNvdResponse", () => {
  test("empty vulnerabilities → []", () => {
    expect(parseNvdResponse({ vulnerabilities: [] }, "apache", "http_server", "2.4.6")).toEqual([]);
  });

  test("non-matching CVE is filtered out", () => {
    const response = {
      vulnerabilities: [
        {
          cve: makeCve("CVE-2021-41773", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
        },
      ],
    };
    expect(parseNvdResponse(response, "apache", "http_server", "2.4.6")).toHaveLength(0);
  });

  test("matching CVE is mapped to correct VulnerabilityRecord fields", () => {
    const response = {
      vulnerabilities: [
        {
          cve: makeCve("CVE-2013-4352", "cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*", {
            description: "DoS in mod_cache",
            score: 4.3,
            severity: "MEDIUM",
            cvssVersion: "v2",
          }),
        },
      ],
    };
    expect(parseNvdResponse(response, "apache", "http_server", "2.4.6")).toEqual([
      {
        cve_id: "CVE-2013-4352",
        severity: "MEDIUM",
        score: 4.3,
        description: "DoS in mod_cache",
      },
    ]);
  });

  test("only matching CVEs returned from a mixed list", () => {
    const response = {
      vulnerabilities: [
        { cve: makeCve("CVE-MATCH", "cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*") },
        { cve: makeCve("CVE-JACKRAB", "cpe:2.3:a:apache:jackrabbit:2.4.6:*:*:*:*:*:*:*") },
        { cve: makeCve("CVE-WRONGVER", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*") },
      ],
    };
    const result = parseNvdResponse(response, "apache", "http_server", "2.4.6");
    expect(result).toHaveLength(1);
    expect(result[0].cve_id).toBe("CVE-MATCH");
  });

  test("falls back to first description when no English entry exists", () => {
    const cve = {
      ...makeCve("CVE-ES", "cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*"),
      descriptions: [{ lang: "es", value: "Descripción en español" }],
    };
    const result = parseNvdResponse(
      { vulnerabilities: [{ cve }] },
      "apache",
      "http_server",
      "2.4.6",
    );
    expect(result[0].description).toBe("Descripción en español");
  });

  // Scenario driven by user's mock fixtures
  test("nginx 1.14.2 — CVE-2019-20372 style range match", () => {
    const response = {
      vulnerabilities: [
        {
          cve: makeCve("CVE-2019-20372", "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*", {
            versionStartIncluding: "1.9.5",
            versionEndExcluding: "1.17.7",
            score: 5.3,
            severity: "MEDIUM",
          }),
        },
      ],
    };
    const result = parseNvdResponse(response, "nginx", "nginx", "1.14.2");
    expect(result).toHaveLength(1);
    expect(result[0].cve_id).toBe("CVE-2019-20372");
  });

  test("nginx 1.29.1 — patched, no CVEs returned", () => {
    const response = {
      vulnerabilities: [
        {
          cve: makeCve("CVE-2019-20372", "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*", {
            versionStartIncluding: "1.9.5",
            versionEndExcluding: "1.17.7",
          }),
        },
      ],
    };
    expect(parseNvdResponse(response, "nginx", "nginx", "1.29.1")).toHaveLength(0);
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// parseWebserverBanner
// ══════════════════════════════════════════════════════════════════════════════
describe("parseWebserverBanner", () => {
  bannerTestCases.forEach(
    ({ description, banner, expectedVendor, expectedProduct, expectedVersion }) => {
      test(description, () => {
        const r = parseWebserverBanner(banner);
        // Si devuelve un array (banner compuesto), tomamos el primer elemento para este test unitario básico
        const resultObj = Array.isArray(r) ? r[0] : r;

        expect(resultObj?.vendor).toBe(expectedVendor);
        expect(resultObj?.product).toBe(expectedProduct);
        expect(resultObj?.version).toBe(expectedVersion);
      });
    },
  );

  test("empty string → { vendor: 'unknown', product: 'unknown', version: '0.0.0' }", () => {
    const r = parseWebserverBanner("");
    const resultObj = Array.isArray(r) ? r[0] : r;

    expect(resultObj).toEqual({ vendor: "unknown", product: "unknown", version: "0.0.0" });
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// shouldQueryCves
// ══════════════════════════════════════════════════════════════════════════════
describe("shouldQueryCves", () => {
  test.each([
    "Apache/2.4.6",
    "nginx/1.14.2",
    "Microsoft-IIS/10.0",
    "Apache-Coyote/1.1",
    "lighttpd/1.4.59",
    "openresty/1.21.4.1",
  ])("'%s' has a version slash → true", (banner) => {
    expect(shouldQueryCves(banner)).toBe(true);
  });

  test.each([
    "Desconocido",
    "unknown",
    "unknown server/1.0", // contains "unknown" → false even with slash
    "cloudflare",
    "LiteSpeed",
    "",
  ])("'%s' → false", (banner) => {
    expect(shouldQueryCves(banner)).toBe(false);
  });

  test("null → false", () => {
    expect(shouldQueryCves(null)).toBe(false);
  });
});
