/**
 * Seeds the public demo tenant used by guest ("Continue as Guest") sessions.
 *
 * - Idempotent: re-running replaces only the demo tenant's scans; no other tenant is touched.
 * - Sanitized: fictional organization on the reserved `.example` TLD, documentation IP ranges
 *   (RFC 5737), and a user whose password is random and never stored or printed.
 * - Creates four completed historical scans so Delta History has three comparisons.
 *
 * Usage: bun run seed:demo
 */
import { db, initializeDatabase } from "../infra/db";
import { PostgresDeltaRepository } from "../src/delta/deltaRepositorio";
import { DeltaEngineService } from "../src/delta/deltaService";
import { PostgresScanRepository } from "../src/scanner/repository";

export const DEMO_ROOT_DOMAIN = "radar-demo.example";
const DEMO_ORG_NAME = "Northwind Labs (Demo)";
const DEMO_TENANT_NAME = "Radar Public Demo";
const DEMO_USER_EMAIL = `guest@${DEMO_ROOT_DOMAIN}`;

// SENSORS.INFRA_STATUS / SENSORS.PRIORITY values from src/const.ts
const STATUS = { MANAGED: 2, VULNERABLE: 3, REVIEW_REQUIRED: 4, SECURE: 5 } as const;
const PRIORITY = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 } as const;

type DemoPort = { port: number; service: string; version: string | null };
type DemoVulnerability = { cve: string; severity: "CRITICAL" | "HIGH" | "MEDIUM"; score: number };
type DemoHost = {
  host: string;
  ip: string;
  statusCode: number;
  webserver: string | null;
  title: string;
  appStatus: number;
  priority: number;
  cdn: 0 | 1;
  headers: { hsts: 0 | 1; csp: 0 | 1; xfo: 0 | 1; nosniff: 0 | 1 };
  ports: DemoPort[];
  stack: Array<{ name: string; version: string | null }>;
  vulnerabilities?: DemoVulnerability[];
};

const host = (subdomain: string): string => `${subdomain}.${DEMO_ROOT_DOMAIN}`;
const HARDENED = { hsts: 1, csp: 1, xfo: 1, nosniff: 1 } as const;
const PARTIAL = { hsts: 1, csp: 0, xfo: 1, nosniff: 0 } as const;
const BARE = { hsts: 0, csp: 0, xfo: 0, nosniff: 0 } as const;
const HTTPS: DemoPort = { port: 443, service: "https", version: null };
const HTTP: DemoPort = { port: 80, service: "http", version: null };

const NGINX_OLD_CVE: DemoVulnerability = { cve: "CVE-2021-23017", severity: "HIGH", score: 7.7 };
const APACHE_OLD_CVE: DemoVulnerability = {
  cve: "CVE-2020-11984",
  severity: "CRITICAL",
  score: 9.8,
};

const www = (ip: string, cdn: 0 | 1, webserver: string): DemoHost => ({
  host: host("www"),
  ip,
  statusCode: 200,
  webserver,
  title: "Northwind Labs — Home",
  appStatus: cdn ? STATUS.MANAGED : STATUS.SECURE,
  priority: PRIORITY.LOW,
  cdn,
  headers: HARDENED,
  ports: [HTTP, HTTPS],
  stack: [{ name: "Next.js", version: null }],
});

const api = (version: string, appStatus: number): DemoHost => ({
  host: host("api"),
  ip: "203.0.113.20",
  statusCode: 200,
  webserver: `nginx/${version}`,
  title: "Northwind API",
  appStatus,
  priority: appStatus === STATUS.SECURE ? PRIORITY.LOW : PRIORITY.MEDIUM,
  cdn: 0,
  headers: PARTIAL,
  ports: [{ port: 443, service: "https", version: `nginx ${version}` }],
  stack: [{ name: "nginx", version }],
  vulnerabilities: version === "1.18.0" ? [NGINX_OLD_CVE] : [],
});

const vpn = (statusCode: number): DemoHost => ({
  host: host("vpn"),
  ip: "198.51.100.40",
  statusCode,
  webserver: "Apache/2.4.41",
  title: "Remote Access Portal",
  appStatus: STATUS.VULNERABLE,
  priority: PRIORITY.HIGH,
  cdn: 0,
  headers: BARE,
  ports: [{ port: 443, service: "https", version: "Apache httpd 2.4.41" }],
  stack: [{ name: "Apache", version: "2.4.41" }],
  vulnerabilities: [APACHE_OLD_CVE],
});

const staging: DemoHost = {
  host: host("staging"),
  ip: "203.0.113.50",
  statusCode: 401,
  webserver: "Apache/2.4.41",
  title: "Staging — Restricted",
  appStatus: STATUS.REVIEW_REQUIRED,
  priority: PRIORITY.HIGH,
  cdn: 0,
  headers: BARE,
  ports: [HTTP, { port: 8080, service: "http-proxy", version: null }],
  stack: [{ name: "Apache", version: "2.4.41" }],
  vulnerabilities: [APACHE_OLD_CVE],
};

const grafana = (statusCode: number, title: string): DemoHost => ({
  host: host("metrics"),
  ip: "203.0.113.60",
  statusCode,
  webserver: null,
  title,
  appStatus: STATUS.VULNERABLE,
  priority: PRIORITY.CRITICAL,
  cdn: 0,
  headers: BARE,
  ports: [{ port: 3000, service: "http", version: "Grafana" }],
  stack: [{ name: "Grafana", version: null }],
});

const docs: DemoHost = {
  host: host("docs"),
  ip: "192.0.2.80",
  statusCode: 200,
  webserver: "cloudflare",
  title: "Northwind Developer Docs",
  appStatus: STATUS.MANAGED,
  priority: PRIORITY.LOW,
  cdn: 1,
  headers: HARDENED,
  ports: [HTTP, HTTPS],
  stack: [{ name: "Docusaurus", version: null }],
};

const ci: DemoHost = {
  host: host("ci"),
  ip: "203.0.113.70",
  statusCode: 403,
  webserver: "Jetty(10.0.13)",
  title: "Build Server",
  appStatus: STATUS.REVIEW_REQUIRED,
  priority: PRIORITY.HIGH,
  cdn: 0,
  headers: PARTIAL,
  ports: [{ port: 8443, service: "https-alt", version: "Jetty 10.0.13" }],
  stack: [{ name: "Jenkins", version: null }],
};

/** Four snapshots, oldest first. Each transition produces additions, removals and mutations. */
const SNAPSHOTS: Array<{ daysAgo: number; hosts: DemoHost[] }> = [
  {
    daysAgo: 21,
    hosts: [www("203.0.113.10", 0, "nginx/1.18.0"), api("1.18.0", 4), vpn(200), staging],
  },
  {
    daysAgo: 14,
    hosts: [
      www("203.0.113.10", 0, "nginx/1.18.0"),
      api("1.24.0", 4),
      vpn(200),
      staging,
      grafana(200, "Grafana"),
    ],
  },
  {
    daysAgo: 7,
    hosts: [
      www("192.0.2.80", 1, "cloudflare"),
      api("1.24.0", 4),
      vpn(403),
      grafana(200, "Grafana"),
      docs,
    ],
  },
  {
    daysAgo: 1,
    hosts: [
      www("192.0.2.80", 1, "cloudflare"),
      api("1.24.0", STATUS.SECURE),
      vpn(403),
      grafana(302, "Grafana — Sign in"),
      docs,
      ci,
    ],
  },
];

const ASN_BY_PREFIX: Record<string, { asn: string; owner: string; cloud: 0 | 1 }> = {
  "192.0.2.": { asn: "AS64496", owner: "Example CDN Network", cloud: 1 },
  "198.51.100.": { asn: "AS64497", owner: "Example Telecom", cloud: 0 },
  "203.0.113.": { asn: "AS64498", owner: "Example Cloud Hosting", cloud: 1 },
};

function asnFor(ip: string): { asn: string; owner: string; cloud: 0 | 1 } {
  const prefix = Object.keys(ASN_BY_PREFIX).find((candidate): boolean => ip.startsWith(candidate));
  if (!prefix) throw new Error(`No demo ASN for ${ip}`);
  return ASN_BY_PREFIX[prefix]!;
}

async function one<T>(promise: Promise<T | undefined>, what: string): Promise<T> {
  const row = await promise;
  if (!row) throw new Error(`[seed:demo] ${what} failed`);
  return row;
}

async function upsertDemoIdentity(): Promise<{ tenantId: number; userId: number; orgId: number }> {
  const existingTenant = await db
    .prepare("SELECT id FROM tenants WHERE is_demo = TRUE")
    .get<{ id: number }>();
  const tenantId =
    existingTenant?.id ??
    (
      await one(
        db
          .prepare(
            `INSERT INTO tenants (name, tenant_type, plan_tier, is_demo)
             VALUES ($1, 'company_internal', 'premium', TRUE) RETURNING id`,
          )
          .get<{ id: number }>(DEMO_TENANT_NAME),
        "demo tenant insert",
      )
    ).id;
  // Premium unlocks Delta History, which the demo exists to show.
  await db
    .prepare(
      `UPDATE tenants SET name = $2, tenant_type = 'company_internal', plan_tier = 'premium'
       WHERE id = $1`,
    )
    .run(tenantId, DEMO_TENANT_NAME);

  const existingOrg = await db
    .prepare("SELECT id FROM organizations WHERE root_domain = $1")
    .get<{ id: number }>(DEMO_ROOT_DOMAIN);
  if (existingOrg) {
    const foreignLink = await db
      .prepare(
        `SELECT 1 AS found FROM tenant_organizations WHERE organization_id = $1 AND tenant_id <> $2`,
      )
      .get(existingOrg.id, tenantId);
    if (foreignLink) {
      throw new Error(
        `[seed:demo] ${DEMO_ROOT_DOMAIN} is linked to a non-demo tenant; refusing to reuse it.`,
      );
    }
  }
  const orgId =
    existingOrg?.id ??
    (
      await one(
        db
          .prepare(
            `INSERT INTO organizations (name, root_domain, verified) VALUES ($1, $2, 1) RETURNING id`,
          )
          .get<{ id: number }>(DEMO_ORG_NAME, DEMO_ROOT_DOMAIN),
        "demo organization insert",
      )
    ).id;
  await db
    .prepare("UPDATE organizations SET name = $2, verified = 1 WHERE id = $1")
    .run(orgId, DEMO_ORG_NAME);

  await db
    .prepare(
      `INSERT INTO whois_data (root_domain, registrar, creationdate, expirationdate, nameservers, raw)
       VALUES ($1, 'Example Registrar, Inc.', '2015-04-02', '2030-04-02', $2, $3)
       ON CONFLICT (root_domain) DO UPDATE SET registrar = EXCLUDED.registrar,
         creationdate = EXCLUDED.creationdate, expirationdate = EXCLUDED.expirationdate,
         nameservers = EXCLUDED.nameservers, raw = EXCLUDED.raw`,
    )
    .run(
      DEMO_ROOT_DOMAIN,
      `ns1.${DEMO_ROOT_DOMAIN}, ns2.${DEMO_ROOT_DOMAIN}`,
      `Domain Name: ${DEMO_ROOT_DOMAIN}\nRegistrar: Example Registrar, Inc.\n(Sanitized demo record)`,
    );

  const emailOwner = await db
    .prepare('SELECT id, tenant_id AS "tenantId" FROM users WHERE email = $1')
    .get<{ id: number; tenantId: number }>(DEMO_USER_EMAIL);
  if (emailOwner && emailOwner.tenantId !== tenantId) {
    throw new Error(`[seed:demo] ${DEMO_USER_EMAIL} belongs to another tenant; refusing.`);
  }
  // The guest flow never uses a password. Store the hash of a random secret nobody knows.
  const unusableHash = await Bun.password.hash(crypto.randomUUID() + crypto.randomUUID(), {
    algorithm: "bcrypt",
    cost: 10,
  });
  await db
    .prepare("DELETE FROM users WHERE tenant_id = $1 AND email <> $2")
    .run(tenantId, DEMO_USER_EMAIL);
  const userId =
    emailOwner?.id ??
    (
      await one(
        db
          .prepare(
            `INSERT INTO users (tenant_id, email, password_hash, role, status)
             VALUES ($1, $2, $3, 'user', 'active') RETURNING id`,
          )
          .get<{ id: number }>(tenantId, DEMO_USER_EMAIL, unusableHash),
        "demo user insert",
      )
    ).id;
  await db
    .prepare("UPDATE users SET password_hash = $2, role = 'user', status = 'active' WHERE id = $1")
    .run(userId, unusableHash);

  await db
    .prepare("DELETE FROM tenant_organizations WHERE tenant_id = $1 OR user_id = $2")
    .run(tenantId, userId);
  await db
    .prepare(
      `INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role)
       VALUES ($1, $2, $3, 'viewer')`,
    )
    .run(tenantId, orgId, userId);

  return { tenantId, userId, orgId };
}

async function replaceDemoScans(ids: {
  tenantId: number;
  userId: number;
  orgId: number;
}): Promise<number[]> {
  const scanFilter = "SELECT id FROM scans WHERE tenant_id = $1";
  await db.prepare(`DELETE FROM scan_changes WHERE scan_id IN (${scanFilter})`).run(ids.tenantId);
  await db.prepare(`DELETE FROM infrastructure WHERE scan_id IN (${scanFilter})`).run(ids.tenantId);
  await db.prepare("DELETE FROM scans WHERE tenant_id = $1").run(ids.tenantId);

  const scanIds: number[] = [];
  for (const snapshot of SNAPSHOTS) {
    const createdAt = new Date(Date.now() - snapshot.daysAgo * 86_400_000).toISOString();
    const scan = await one(
      db
        .prepare(
          `INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root, created_at,
             last_activity_at, delta_attempted_at, terminal_event_emitted_at)
           VALUES ($1, $2, $3, 'completed', $4, $5, $5, $5, $5) RETURNING id`,
        )
        .get<{ id: number }>(ids.tenantId, ids.userId, ids.orgId, DEMO_ROOT_DOMAIN, createdAt),
      "demo scan insert",
    );
    scanIds.push(scan.id);

    for (const ip of new Set(snapshot.hosts.map((demoHost): string => demoHost.ip))) {
      const asn = asnFor(ip);
      await db
        .prepare(
          `INSERT INTO infrastructure (scan_id, ip, asn, asn_owner, country, region, org, asname,
             hosting, iscloud, isproxy, ip_api_enriched, ip_api_enriched_at)
           VALUES ($1, $2, $3, $4, 'US', 'Example Region', $4, $4, 1, $5, 0, 1, $6)`,
        )
        .run(scan.id, ip, asn.asn, asn.owner, asn.cloud, createdAt);
    }

    for (const demoHost of snapshot.hosts) {
      await insertTarget(scan.id, demoHost, createdAt);
    }
  }
  return scanIds;
}

async function insertTarget(scanId: number, demoHost: DemoHost, createdAt: string): Promise<void> {
  const target = await one(
    db
      .prepare(
        `INSERT INTO targets (scan_id, host, ip, url, root_domain, title, infra_type, webserver,
           status_code, scan_status, cdn, action, hsts, csp, xfo, nosniff, priority, app_status,
           is_server_trustful, analysis_phase, analysis_state, analysis_confidence, evidence_json)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'DONE', $10, 3, $11, $12, $13, $14, $15, $16,
           1, 3, 'complete', 'high', $17)
         RETURNING id`,
      )
      .get<{ id: number }>(
        scanId,
        demoHost.host,
        demoHost.ip,
        `https://${demoHost.host}`,
        DEMO_ROOT_DOMAIN,
        demoHost.title,
        asnFor(demoHost.ip).cloud ? 1 : 2,
        demoHost.webserver,
        demoHost.statusCode,
        demoHost.cdn,
        demoHost.headers.hsts,
        demoHost.headers.csp,
        demoHost.headers.xfo,
        demoHost.headers.nosniff,
        demoHost.priority,
        demoHost.appStatus,
        JSON.stringify({
          dns: true,
          asn: true,
          http: true,
          whois: true,
          nmap: true,
          whatweb: true,
        }),
      ),
    `target insert for ${demoHost.host}`,
  );

  for (const port of demoHost.ports) {
    await db
      .prepare(
        `INSERT INTO ports (target_id, port, protocol, transport, service, version)
         VALUES ($1, $2, NULL, NULL, $3, $4)`,
      )
      .run(target.id, port.port, port.service, port.version);
  }
  for (const technology of demoHost.stack) {
    await db
      .prepare("INSERT INTO http_stack (target_id, name, version) VALUES ($1, $2, $3)")
      .run(target.id, technology.name, technology.version);
  }
  await db
    .prepare(
      `INSERT INTO http_attempts (target_id, ordinal, kind, method, request_header, status_code,
         size_bytes, size_complete, error, attempted_at)
       VALUES ($1, 0, 'baseline', 'GET', NULL, $2, 4096, 1, NULL, $3)`,
    )
    .run(target.id, demoHost.statusCode, createdAt);
  for (const vulnerability of demoHost.vulnerabilities ?? []) {
    await db
      .prepare(
        `INSERT INTO vulnerabilities (target_id, cve_id, severity, score, description, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
      )
      .run(
        target.id,
        vulnerability.cve,
        vulnerability.severity,
        vulnerability.score,
        `Public advisory matched to banner ${demoHost.webserver ?? "unknown"} (demo data).`,
        createdAt,
      );
  }
}

export async function seedDemo(): Promise<void> {
  await initializeDatabase();

  const { ids, scanIds } = await db.transaction(async () => {
    const identity = await upsertDemoIdentity();
    return { ids: identity, scanIds: await replaceDemoScans(identity) };
  });

  // Delta History comes from the real delta engine, not hand-written rows.
  const deltaEngine = new DeltaEngineService(
    new PostgresScanRepository(db),
    new PostgresDeltaRepository(db),
  );
  for (const scanId of scanIds) {
    await deltaEngine.computeDelta(scanId);
    await db
      .prepare(
        `UPDATE scan_changes SET created_at = (SELECT created_at FROM scans WHERE id = $1)
         WHERE scan_id = $1`,
      )
      .run(scanId);
  }

  console.log(
    `[seed:demo] Demo tenant ${ids.tenantId}, organization ${ids.orgId} (${DEMO_ROOT_DOMAIN}), ` +
      `${scanIds.length} completed scans.`,
  );
}

if (import.meta.main) {
  seedDemo()
    .catch((error: unknown): void => {
      console.error(error);
      process.exitCode = 1;
    })
    .finally((): void => {
      void db.close();
    });
}
