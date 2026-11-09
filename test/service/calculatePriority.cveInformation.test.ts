
import { describe, test, expect } from "bun:test";
import { SENSORS } from "../../src/const";
import { createPort, createTarget } from './calculatePriority.test';
import { buildRiskContext } from '../../src/scanner/domain/heuristics/buildRiskContext';
import { calculatePriority, calculateRiskTotal } from '../../src/scanner/domain/heuristics/calculatePriority';
import { AnalyzedTarget } from '../../src/types';

const organizations = [{
  name: "Technology CVE Enrichment",
  assets: [
    // Tecnología y versión identificadas.
    createTarget("apache-01.cve.example", {
      webserver: "Apache/2.4.49",
    }),

    // Misma tecnología, versión diferente.
    createTarget("apache-02.cve.example", {
      webserver: "Apache/2.4.58",
    }),

    // Tecnología identificada, versión desconocida.
    createTarget("nginx-01.cve.example", {
      webserver: "nginx",
    }),

    // Tecnología diferente.
    createTarget("iis-01.cve.example", {
      webserver: "Microsoft-IIS/10.0",
    }),

    // Sin fingerprint de servidor.
    createTarget("unknown-01.cve.example", {
      webserver: null,
      http_stack: [],
    }),
  ],
},
{
  name: "Technology CVE Enrichment",
  assets: [
    // Tecnología y versión identificadas.
    createTarget("apache-01.cve.example", {
      webserver: "Apache/2.4.49",
    }),

    // Misma tecnología, versión diferente.
    createTarget("apache-02.cve.example", {
      webserver: "Apache/2.4.58",
    }),

    // Tecnología identificada, versión desconocida.
    createTarget("nginx-01.cve.example", {
      webserver: "nginx",
    }),

    // Tecnología diferente.
    createTarget("iis-01.cve.example", {
      webserver: "Microsoft-IIS/10.0",
    }),

    // Sin fingerprint de servidor.
    createTarget("unknown-01.cve.example", {
      webserver: null,
      http_stack: [],
    }),
  ],
},
] satisfies {
  name: string;
  assets: AnalyzedTarget[];
}[];

describe("CVE informational isolation", () => {
  test("CVE metadata must not affect risk scoring", () => {
    const target = createTarget("apache.example", {
      webserver: "Apache/2.4.49",
      open_ports: [
        createPort(80, "http"),
        createPort(443, "https"),
      ],
    });

    const baseline = calculatePriority(target);

    const enrichedTarget = {
      ...target,
      // Simulación de enriquecimiento informativo.
      cves: [
        {
          id: "CVE-2021-41773",
          description: "Path traversal vulnerability",
          severity: "HIGH",
        },
      ],
    };

    const enriched = calculatePriority(enrichedTarget);

    expect(enriched).toEqual(baseline);
  });
});