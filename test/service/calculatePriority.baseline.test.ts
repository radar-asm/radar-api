import { describe, expect, test } from "bun:test";
import { SENSORS } from "../../src/const";
import { buildScanSummary } from "../../src/scanner/domain/scanSummary";
import { buildRiskContext } from "../../src/scanner/domain/heuristics/buildRiskContext";
import {
  calculatePriority,
  calculateRiskBreakdown,
  calculateRiskTotal,
} from "../../src/scanner/domain/heuristics/calculatePriority";
import type { AnalyzedTarget } from "../../src/types";
import { createPort, createTarget } from "./calculatePriority.test";

const organizations = [
  {
    name: "Technology Combinations",
    assets: [
      // Aplicación web con stack tecnológico conocido.
      createTarget("app.tech.example", {
        http_stack: [
          { name: "nginx", version: "1.24.0" },
          { name: "PHP", version: "8.2.0" },
          { name: "Laravel", version: null },
        ],
      }),

      // Aplicación con headers de seguridad ausentes.
      createTarget("portal.tech.example", {
        http_intel: {
          protocol: 2,
          status: 200,
          security: {
            hsts: false,
            csp: false,
            xfo: false,
            nosniff: false,
          },
          server: "Apache",
          poweredBy: "PHP",
          cookies: true,
          attempts: [],
        },
        webserver: "Apache/2.4.49",
      }),

      // API con exposición web y acceso remoto.
      createTarget("api.tech.example", {
        open_ports: [createPort(443, "https"), createPort(22, "ssh")],
      }),

      // Infraestructura de datos con tecnologías identificables.
      createTarget("redis.tech.example", {
        http_stack: [],
        open_ports: [createPort(6379, "redis", "Redis 7.0")],
      }),

      // CI/CD y administración de infraestructura.
      createTarget("jenkins.tech.example", {
        http_stack: [{ name: "Jenkins", version: "2.440.0" }],
        open_ports: [createPort(8080, "http-proxy"), createPort(22, "ssh")],
      }),
    ],
  },
  {
    name: "Mixed Infrastructure",
    assets: [
      // Base de datos + almacenamiento.
      createTarget("storage.mixed.example", {
        open_ports: [createPort(5432, "postgresql"), createPort(9200, "elasticsearch")],
      }),

      // Servicio administrativo + acceso remoto.
      createTarget("admin.mixed.example", {
        open_ports: [createPort(22, "ssh"), createPort(3389, "ms-wbt-server")],
      }),

      // Infraestructura DevOps + base de datos.
      createTarget("docker.mixed.example", {
        infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
        open_ports: [
          createPort(2375, "docker"),
          createPort(5432, "postgresql"),
          createPort(22, "ssh"),
        ],
      }),

      // Entorno de desarrollo sin puertos adicionales.
      createTarget("dev.mixed.example"),

      // Activo de negocio sin servicios de datos expuestos.
      createTarget("payment.mixed.example"),
    ],
  },
  {
    name: "HTTP Security States",
    assets: [
      // HTTP sin HTTPS.
      createTarget("http.security.example", {
        url: "http://http.security.example",
      }),

      // HTTPS con headers completos.
      createTarget("secure.security.example"),

      // HTTPS sin headers de seguridad.
      createTarget("weak.security.example", {
        http_intel: {
          protocol: 2,
          status: 200,
          security: {
            hsts: false,
            csp: false,
            xfo: false,
            nosniff: false,
          },
          server: "nginx",
          poweredBy: null,
          cookies: true,
          attempts: [],
        },
      }),

      // Superficie detectada, pero sin respuesta HTTP.
      createTarget("unresponsive.security.example", {
        status_code: 0,
        http_intel: {
          protocol: null,
          status: 0,
          security: {
            hsts: false,
            csp: false,
            xfo: false,
            nosniff: false,
          },
          server: null,
          poweredBy: null,
          cookies: null,
          attempts: [],
        },
      }),
    ],
  },
  {
    name: "Non-Web Services",
    assets: [
      // DNS por UDP. No existe superficie HTTP.
      createTarget("dns.network.example", {
        url: "",
        title: "",
        status_code: 0,
        http_intel: {
          protocol: null,
          status: 0,
          security: {
            hsts: false,
            csp: false,
            xfo: false,
            nosniff: false,
          },
          server: null,
          poweredBy: null,
          cookies: null,
          attempts: [],
        },
        http_stack: [],
        open_ports: [createPort(53, "domain")],
        evidence: {
          dns: true,
          asn: true,
          http: false,
          whois: true,
          nmap: true,
          whatweb: false,
        },
      }),

      // NTP por UDP. Headers vulnerables simulados, sin HTTP.
      createTarget("ntp.network.example", {
        url: "",
        title: "",
        status_code: 0,
        http_intel: {
          protocol: null,
          status: 0,
          security: {
            hsts: false,
            csp: false,
            xfo: false,
            nosniff: false,
          },
          server: null,
          poweredBy: null,
          cookies: null,
          attempts: [],
        },
        http_stack: [],
        open_ports: [createPort(123, "ntp")],
        evidence: {
          dns: true,
          asn: true,
          http: false,
          whois: true,
          nmap: true,
          whatweb: false,
        },
      }),

      // SNMP por UDP. Sin HTTP.
      createTarget("monitor.network.example", {
        url: "",
        title: "",
        status_code: 0,
        http_intel: {
          protocol: null,
          status: 0,
          security: {
            hsts: false,
            csp: false,
            xfo: false,
            nosniff: false,
          },
          server: null,
          poweredBy: null,
          cookies: null,
          attempts: [],
        },
        http_stack: [],
        open_ports: [createPort(161, "snmp")],
        evidence: {
          dns: true,
          asn: true,
          http: false,
          whois: true,
          nmap: true,
          whatweb: false,
        },
      }),
    ],
  },
  {
    name: "Protected Web - Exposed Infrastructure",
    assets: [
      // DB + admin. HTTPS seguro, CDN activo.
      createTarget("db.admin.example", {
        cdn: 1,
        url: "https://db.admin.example",
        status_code: 200,
        http_intel: {
          protocol: 2,
          status: 200,
          security: {
            hsts: true,
            csp: true,
            xfo: true,
            nosniff: true,
          },
          server: "nginx",
          poweredBy: null,
          cookies: true,
          attempts: [],
        },
        open_ports: [
          createPort(443, "https"),
          createPort(5432, "postgresql"),
          createPort(22, "ssh"),
        ],
      }),

      // Redis expuesto, pero web segura y CDN activo.
      createTarget("redis.admin.example", {
        cdn: 1,
        url: "https://redis.admin.example",
        http_intel: {
          protocol: 2,
          status: 200,
          security: {
            hsts: true,
            csp: true,
            xfo: true,
            nosniff: true,
          },
          server: "nginx",
          poweredBy: null,
          cookies: true,
          attempts: [],
        },
        open_ports: [createPort(443, "https"), createPort(6379, "redis")],
      }),

      // Web segura, identidad DB, pero DB sin puerto expuesto.
      createTarget("db-portal.admin.example", {
        cdn: 1,
        url: "https://db-portal.admin.example",
        http_intel: {
          protocol: 2,
          status: 200,
          security: {
            hsts: true,
            csp: true,
            xfo: true,
            nosniff: true,
          },
          server: "nginx",
          poweredBy: null,
          cookies: true,
          attempts: [],
        },
        open_ports: [createPort(443, "https")],
      }),
    ],
  },
  {
    name: "Contextual Inference",
    assets: [
      // API + auth + SSH.
      createTarget("api.auth.example", {
        open_ports: [createPort(443, "https"), createPort(22, "ssh")],
      }),

      // Producción + staging + DB.
      createTarget("prod.staging.db.example", {
        open_ports: [createPort(5432, "postgresql"), createPort(443, "https")],
      }),

      // Identidad de administración, sin servicio administrativo expuesto.
      createTarget("admin.portal.example", {
        open_ports: [createPort(443, "https")],
      }),

      // Identidad de DB y tecnología detectada en HTTP stack,
      // pero sin puerto de base de datos.
      createTarget("database-stack.example", {
        http_stack: [
          { name: "nginx", version: "1.24.0" },
          { name: "PostgreSQL", version: "16.0" },
        ],
        open_ports: [createPort(443, "https")],
      }),

      // DevOps + SSH + HTTP seguro.
      createTarget("jenkins.prod.example", {
        open_ports: [
          createPort(443, "https"),
          createPort(22, "ssh"),
          createPort(8080, "http-proxy"),
        ],
      }),
    ],
  },
  //---
  {
    name: "Technology vs Exposure",
    assets: [
      // PostgreSQL fingerprinted, sin puerto DB.
      createTarget("tech-01.example", {
        http_stack: [
          { name: "nginx", version: "1.24.0" },
          { name: "PostgreSQL", version: "16.0" },
        ],
        open_ports: [createPort(443, "https")],
      }),

      // PostgreSQL expuesto, sin fingerprint HTTP.
      createTarget("tech-02.example", {
        http_stack: [],
        open_ports: [createPort(5432, "postgresql")],
      }),

      // Redis fingerprinted, sin puerto Redis.
      createTarget("tech-03.example", {
        http_stack: [
          { name: "nginx", version: "1.24.0" },
          { name: "Redis", version: "7.0" },
        ],
        open_ports: [createPort(443, "https")],
      }),

      // Redis expuesto y tecnología HTTP independiente.
      createTarget("tech-04.example", {
        http_stack: [{ name: "nginx", version: "1.24.0" }],
        open_ports: [createPort(443, "https"), createPort(6379, "redis")],
      }),
    ],
  },
  //---
  {
    name: "Identity Fingerprint Exposure Matrix",
    assets: [
      // DB en hostname, tecnología DB detectada, sin puerto DB.
      createTarget("db.mysql.example", {
        http_stack: [
          { name: "nginx", version: "1.24.0" },
          { name: "MySQL", version: "8.0" },
        ],
        open_ports: [createPort(443, "https")],
      }),

      // Hostname genérico, tecnología DB fingerprinted, DB expuesta.
      createTarget("node-01.mysql.example", {
        http_stack: [
          { name: "nginx", version: "1.24.0" },
          { name: "MySQL", version: "8.0" },
        ],
        open_ports: [createPort(443, "https"), createPort(3306, "mysql")],
      }),

      // Admin en hostname, SSH expuesto.
      createTarget("admin-01.example", {
        open_ports: [createPort(443, "https"), createPort(22, "ssh")],
      }),

      // Hostname genérico, SSH expuesto.
      createTarget("node-02.example", {
        open_ports: [createPort(443, "https"), createPort(22, "ssh")],
      }),

      // Hostname de producción, DB expuesta.
      createTarget("prod-db.example", {
        open_ports: [createPort(5432, "postgresql")],
      }),

      // Hostname genérico, misma DB expuesta.
      createTarget("node-03.example", {
        open_ports: [createPort(5432, "postgresql")],
      }),
    ],
  },
  {
    name: "Conflicting Context Signals",
    assets: [
      // Hostname admin, pero solo servidor web.
      createTarget("admin-web.conflict.example", {
        open_ports: [createPort(443, "https")],
        http_stack: [{ name: "nginx", version: "1.24.0" }],
      }),

      // Hostname DB, pero solo servidor web y tecnología Redis fingerprinted.
      createTarget("db-web.conflict.example", {
        http_stack: [
          { name: "nginx", version: "1.24.0" },
          { name: "Redis", version: "7.0" },
        ],
        open_ports: [createPort(443, "https")],
      }),

      // Hostname genérico, pero servicio administrativo y DB expuestos.
      createTarget("node-04.conflict.example", {
        open_ports: [
          createPort(5432, "postgresql"),
          createPort(22, "ssh"),
          createPort(8080, "http-proxy"),
        ],
      }),

      // Hostname payment, sin servicios de datos ni aplicación.
      createTarget("payment-node.conflict.example", {
        url: "",
        title: "",
        status_code: 0,
        http_stack: [],
        open_ports: [createPort(22, "ssh")],
        evidence: {
          dns: true,
          asn: true,
          http: false,
          whois: true,
          nmap: true,
          whatweb: false,
        },
      }),

      // Hostname prod, pero sin servicios expuestos.
      createTarget("prod-node.conflict.example", {
        url: "",
        title: "",
        status_code: 0,
        http_stack: [],
        open_ports: [],
        evidence: {
          dns: true,
          asn: true,
          http: false,
          whois: true,
          nmap: true,
          whatweb: false,
        },
      }),
    ],
  },
] satisfies {
  name: string;
  assets: AnalyzedTarget[];
}[];
const priorityName = (priority: number): "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "UNKNOWN" => {
  switch (priority) {
    case SENSORS.PRIORITY.LOW:
      return "LOW";
    case SENSORS.PRIORITY.MEDIUM:
      return "MEDIUM";
    case SENSORS.PRIORITY.HIGH:
      return "HIGH";
    case SENSORS.PRIORITY.CRITICAL:
      return "CRITICAL";
    default:
      return "UNKNOWN";
  }
};

describe("Organization contextual baseline", () => {
  for (const organization of organizations) {
    test(organization.name, () => {
      console.log(`\n========== ${organization.name} ==========`);

      const results = organization.assets.map((asset) => {
        const context = buildRiskContext(asset);
        const riskBreakdown = calculateRiskBreakdown(context);

        const temperature = calculateRiskTotal(context);
        const priority = calculatePriority(asset);

        const result = {
          host: asset.host,

          breakdown: {
            network: riskBreakdown.network,

            impact: context.impact.matchedKeywords.map((item) => item.keyword),

            ports: context.exposure.ports,

            temperature,
            priority: priorityName(priority),
          },
        };

        console.log(result);

        return {
          temperature,
          priority,
        };
      });

      const distribution = {
        totalAssets: results.length,

        LOW: results.filter((r) => r.priority === SENSORS.PRIORITY.LOW).length,

        MEDIUM: results.filter((r) => r.priority === SENSORS.PRIORITY.MEDIUM).length,

        HIGH: results.filter((r) => r.priority === SENSORS.PRIORITY.HIGH).length,

        CRITICAL: results.filter((r) => r.priority === SENSORS.PRIORITY.CRITICAL).length,

        averageTemperature: results.reduce((sum, r) => sum + r.temperature, 0) / results.length,
      };

      console.log("Organization distribution:", distribution);

      expect(results).toHaveLength(organization.assets.length);
    });
  }
});


describe("calibrated network exposure", () => {
  test("does not add unexplained network risk for standard web ports", () => {
    const target = createTarget("www.example", {
      open_ports: [createPort(80, "http"), createPort(443, "https")],
    });
    const context = buildRiskContext(target);

    expect(calculateRiskBreakdown(context).network).toBe(0);
    expect(calculateRiskTotal(context)).toBe(0);
  });

  test("classifies an isolated exposed data service as HIGH", () => {
    const target = createTarget("node.example", {
      open_ports: [createPort(5432, "postgresql")],
    });

    expect(calculateRiskBreakdown(buildRiskContext(target)).network).toBe(45);
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.HIGH);
  });

  test("keeps isolated remote access at MEDIUM", () => {
    const target = createTarget("node.example", {
      open_ports: [createPort(22, "ssh")],
    });

    expect(calculateRiskBreakdown(buildRiskContext(target)).network).toBe(22);
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.MEDIUM);
  });

  test("keeps an isolated unknown port at LOW", () => {
    const target = createTarget("node.example", {
      open_ports: [createPort(12345, "unknown")],
    });

    expect(calculateRiskBreakdown(buildRiskContext(target)).network).toBe(10);
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("recognizes administration identity combined with remote access", () => {
    const target = createTarget("root.portal.example", {
      open_ports: [createPort(22, "ssh")],
    });

    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.HIGH);
  });

  test("raises DevOps exposure combined with remote access to HIGH", () => {
    const target = createTarget("node.example", {
      open_ports: [createPort(8080, "http-proxy"), createPort(22, "ssh")],
    });

    expect(calculateRiskTotal(buildRiskContext(target))).toBe(45);
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.HIGH);
  });
});


describe("global scan risk integration", () => {
  test("sets the global status to HIGH when a recalculated asset requires high priority", () => {
    const targets = [
      createTarget("node.example", {
        open_ports: [createPort(5432, "postgresql")],
      }),
      createTarget("www.example", {
        open_ports: [createPort(80, "http"), createPort(443, "https")],
      }),
    ];

    const summary = buildScanSummary(
      targets.map((target) => ({
        priority: calculatePriority(target),
        webserver: target.webserver,
        hsts: target.http_intel?.security.hsts ?? null,
        csp: target.http_intel?.security.csp ?? null,
        xfo: target.http_intel?.security.xfo ?? null,
        nosniff: target.http_intel?.security.nosniff ?? null,
        openPortsCount: target.open_ports?.length ?? 0,
      })),
    );

    expect(summary.globalRiskScore).toBe("HIGH");
    expect(summary.criticalHosts).toBe(1);
  });
});
