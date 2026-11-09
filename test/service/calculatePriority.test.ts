import { expect, test } from "bun:test";
import { calculatePriority, calculateRiskTotal } from "../../src/scanner/domain/heuristics/calculatePriority";
import type { AnalyzedTarget } from "../../src/types";
import { SENSORS } from "../../src/const";
import { buildRiskContext } from '../../src/scanner/domain/heuristics/buildRiskContext';

const nmapFixture = {
  host: "nmap.org",
  url: null,
  title: null,
  webserver: null,
  cdn: null,
  infra_type: null,
  http_intel: null,

  http_stack: [
    {
      name: "apache",
      version: "2.4.5",
    },
  ],

  open_ports: [
    {
      port: 22,
      protocol: 3,
      transport: 20,
      service: "ssh",
      version: "OpenSSH 7.4 (protocol 2.0)",
    },
  ],

  vulnerabilities: null,

  analysis_phase: null,
  analysis_state: null,
  analysis_confidence: null,

  evidence: {
    dns: true,
    asn: true,
    http: null,
    whois: true,
    nmap: true,
    whatweb: null,
  },
} as unknown as AnalyzedTarget;


type TargetOverrides = Partial<AnalyzedTarget>;

const defaultSecurity = {
  hsts: true,
  csp: true,
  xfo: true,
  nosniff: true,
};

export function createTarget(
  host: string,
  overrides: TargetOverrides = {},
): AnalyzedTarget {
  const base: AnalyzedTarget = {
    scanId: 1,
    id: 1,

    host,
    ip: "192.0.2.10",

    url: "https://" + host,
    status_code: 200,
    title: "Application",
    webserver: null,
    cdn: 1,

    country: "US",
    query: null,
    hosting: true,
    proxy: false,
    reverse: null,
    asname: null,
    as: null,
    org: "Example Cloud",
    regionName: "Example Region",
    status: "success",
    message: null,
    isProxy: false,
    isCloud: true,

    asn: "AS64500",
    asn_owner: "Example Cloud",

    priority: SENSORS.PRIORITY.LOW,
    infra_type: SENSORS.INFRA_TYPE.CLOUD,
    action: SENSORS.ACTION.READY,

    analysis_phase: 3,
    analysis_state: "complete",
    analysis_confidence: "high",

    evidence: {
      dns: true,
      asn: true,
      http: true,
      whois: true,
      nmap: true,
      whatweb: true,
    },

    http_intel: {
      protocol: 2,
      status: 200,
      security: { ...defaultSecurity },
      server: null,
      poweredBy: null,
      cookies: null,
      attempts: [],
    },

    http_stack: [
      { name: "nginx", version: null },
    ],

    open_ports: [],

    vulnerabilities: [],

    infra_status: null,
    app_status: 1,

    whois: {
      registrar: "Example Registrar",
      creationDate: "2020-01-01T00:00:00Z",
      expirationDate: "2030-01-01T00:00:00Z",
      nameServers: ["ns1.example.net"],
      status: [],
      emails: null,
      raw: "",
    },

    whois_raw: null,
  };

  return {
    ...base,
    ...overrides,
  };
}

export function createPort(
  port: number,
  service: string,
  version: string | null = null,
) {
  return {
    port,
    service,
    version,
    protocol: 3,
    transport: 20,
  };
}

export const organizations = [
  {
    name: "Acme Corp",
    assets: [
      createTarget("www.acme.example"),

      createTarget("api.acme.example"),

      createTarget("static.acme.example"),
    ],
  },

  {
    name: "SaaS Labs",
    assets: [
      createTarget("api.saas.example"),

      createTarget("ssh.saas.example", {
        url: "",
        status_code: 0,
        http_intel: {
          protocol: null,
          status: 0,
          security: { ...defaultSecurity },
          server: null,
          poweredBy: null,
          cookies: null,
          attempts: [],
        },
        evidence: {
          dns: true,
          asn: true,
          http: false,
          whois: true,
          nmap: true,
          whatweb: false,
        },
        http_stack: [],
        open_ports: [
          createPort(22, "ssh", "OpenSSH"),
        ],
      }),

      createTarget("cloud.saas.example", {
        open_ports: [
          createPort(8080, "http-proxy"),
        ],
      }),
    ],
  },

  {
    name: "Fintech Corp",
    assets: [
      createTarget("payment.fintech.example", {
        open_ports: [
          createPort(5432, "postgresql"),
        ],
      }),

      createTarget("db.fintech.example", {
        open_ports: [
          createPort(5432, "postgresql"),
        ],
      }),

      createTarget("auth.fintech.example"),
    ],
  },

  {
    name: "Shadow IT Ltd",
    assets: [
      createTarget("docker.shadow.example", {
        infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
        open_ports: [
          createPort(2375, "docker"),
          createPort(22, "ssh"),
        ],
      }),

      createTarget("redis.shadow.example", {
        open_ports: [
          createPort(6379, "redis"),
        ],
      }),

      createTarget("postgres.shadow.example", {
        open_ports: [
          createPort(5432, "postgresql"),
        ],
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


test("Real fixture: nmap.org", () => {
  const priority = calculatePriority(nmapFixture);
  expect(priority).toBeGreaterThanOrEqual(SENSORS.PRIORITY.LOW);
  expect(priority).toBeLessThanOrEqual(SENSORS.PRIORITY.CRITICAL);
});