import { db, initializeDatabase } from "../infra/db";
import type { VulnerabilityRecord } from "../helpers/cveService";
import { ChangeType } from "./types";

async function runSeed(): Promise<void> {
  await initializeDatabase();
  const passwordHash = await Bun.password.hash("Password123!", { algorithm: "bcrypt", cost: 10 });

  await db.transaction(async (): Promise<void> => {
    await db.exec(`
      TRUNCATE TABLE ports, targets, infrastructure, scans, tenant_organizations,
        users, whois_data, organizations, tenants RESTART IDENTITY CASCADE
    `);

    const tenantCompany = await db
      .prepare(
        `
      INSERT INTO tenants (name, tenant_type, plan_tier)
      VALUES ('Radar Demo Internal', 'company_internal', 'premium') RETURNING id
    `,
      )
      .get<{ id: number }>();
    if (!tenantCompany) throw new Error("No se pudo crear el tenant de seed");

    const orgAcme = await db
      .prepare(
        `
      INSERT INTO organizations (name, root_domain, verified)
      VALUES ('Radar Demo', 'radar-demo.test', 1) RETURNING id
    `,
      )
      .get<{ id: number }>();
    const orgInitech = await db
      .prepare(
        `
      INSERT INTO organizations (name, root_domain, verified)
      VALUES ('Initech Systems', 'initech.com', 1) RETURNING id
    `,
      )
      .get<{ id: number }>();
    const orgNmap = await db
      .prepare(
        `
      INSERT INTO organizations (name, root_domain, verified)
      VALUES ('Nmap Scanme', 'nmap.org', 1) RETURNING id
    `,
      )
      .get<{ id: number }>();
    if (!orgAcme || !orgInitech || !orgNmap)
      throw new Error("No se pudieron crear organizaciones de seed");

    await db
      .prepare(
        `
      INSERT INTO whois_data (root_domain, registrar, creationdate, expirationdate, nameservers, raw)
      VALUES ($1, $2, $3, $4, $5, $6)
    `,
      )
      .run(
        "radar-demo.test",
        "MarkMonitor Inc.",
        "1997-01-15",
        "2028-01-15",
        "ns1.radar-demo.test, ns2.radar-demo.test",
        "Raw WHOIS Data...",
      );
    await db
      .prepare(
        `
      INSERT INTO whois_data (root_domain, registrar, creationdate, expirationdate, nameservers, raw)
      VALUES ($1, $2, $3, $4, $5, $6)
    `,
      )
      .run(
        "initech.com",
        "GoDaddy LLC",
        "2005-03-10",
        "2029-03-10",
        "ns1.initech.com, ns2.initech.com",
        "Raw WHOIS Data...",
      );
    await db
      .prepare(
        `
      INSERT INTO whois_data (root_domain, registrar, creationdate, expirationdate, nameservers, raw)
      VALUES ($1, $2, $3, $4, $5, $6)
    `,
      )
      .run(
        "nmap.org",
        "Namecheap Inc.",
        "2001-08-28",
        "2028-08-28",
        "ns1.linode.com, ns2.linode.com",
        "Raw WHOIS Data for nmap.org",
      );

    const addUser = async (tenantId: number, email: string, role = "user"): Promise<number> => {
      const user = await db
        .prepare(
          `
        INSERT INTO users (tenant_id, email, password_hash, role, status)
        VALUES ($1, $2, $3, $4, 'active') RETURNING id
      `,
        )
        .get<{ id: number }>(tenantId, email, passwordHash, role);
      if (!user) throw new Error(`No se pudo crear usuario de seed: ${email}`);
      return user.id;
    };
    const platformAdminId = await addUser(tenantCompany.id, "admin@platform.com", "platform_admin");
    const ownerAcmeId = await addUser(tenantCompany.id, "owner@radar-demo.test");
    const employeeAcmeId = await addUser(tenantCompany.id, "employee@radar-demo.test");
    const auditorAcmeId = await addUser(tenantCompany.id, "auditor@radar-demo.test");
    const tenantInitech = await db
      .prepare(
        `
      INSERT INTO tenants (name, tenant_type, plan_tier)
      VALUES ('Initech Systems', 'company_internal', 'premium') RETURNING id
    `,
      )
      .get<{ id: number }>();
    if (!tenantInitech) throw new Error("No se pudo crear tenant Initech");
    const ownerInitechId = await addUser(tenantInitech.id, "owner@initech.com");
    const ownerNmapId = await addUser(tenantCompany.id, "owner@nmap.org");
    const employeeNmapId = await addUser(tenantCompany.id, "employee@nmap.org");

    const link = async (
      tenantId: number,
      orgId: number,
      userId: number,
      role: string,
      invitedBy?: number,
    ): Promise<void> => {
      await db
        .prepare(
          `
        INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role, invited_by)
        VALUES ($1, $2, $3, $4, $5)
      `,
        )
        .run(tenantId, orgId, userId, role, invitedBy ?? null);
    };
    await link(tenantCompany.id, orgAcme.id, ownerAcmeId, "internal_owner");
    await link(tenantCompany.id, orgAcme.id, employeeAcmeId, "viewer");
    await link(tenantCompany.id, orgAcme.id, auditorAcmeId, "external_auditor", ownerAcmeId);
    await link(tenantInitech.id, orgInitech.id, ownerInitechId, "internal_owner");
    await link(tenantCompany.id, orgNmap.id, ownerNmapId, "internal_owner");
    await link(tenantCompany.id, orgNmap.id, employeeNmapId, "viewer");

    const addScan = async (
      tenantId: number,
      userId: number,
      orgId: number,
      root: string,
    ): Promise<number> => {
      const scan = await db
        .prepare(
          `
        INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root)
        VALUES ($1, $2, $3, 'completed', $4) RETURNING id
      `,
        )
        .get<{ id: number }>(tenantId, userId, orgId, root);
      if (!scan) throw new Error(`No se pudo crear scan de seed para ${root}`);
      return scan.id;
    };
    const scanAcmeId = await addScan(tenantCompany.id, ownerAcmeId, orgAcme.id, "radar-demo.test");
    const scanInitechId = await addScan(
      tenantInitech.id,
      ownerInitechId,
      orgInitech.id,
      "initech.com",
    );

    await db
      .prepare(
        `
      INSERT INTO infrastructure (scan_id, ip, asn, asn_owner, country, hosting, iscloud)
      VALUES ($1, '192.0.2.1', 'AS13335', 'Cloudflare Inc.', 'US', 1, 1)
    `,
      )
      .run(scanAcmeId);

    const addTarget = async (
      scanId: number,
      host: string,
      ip: string,
      url: string,
      root: string,
      title: string,
      cdn: number,
      hsts: number,
    ): Promise<number> => {
      const target = await db
        .prepare(
          `
        INSERT INTO targets (scan_id, host, ip, url, root_domain, title, status_code, scan_status, cdn, hsts)
        VALUES ($1, $2, $3, $4, $5, $6, 200, 'DONE', $7, $8) RETURNING id
      `,
        )
        .get<{ id: number }>(scanId, host, ip, url, root, title, cdn, hsts);
      if (!target) throw new Error(`No se pudo crear target de seed: ${host}`);
      return target.id;
    };
    const apiTargetId = await addTarget(
      scanAcmeId,
      "api.radar-demo.test",
      "192.0.2.1",
      "https://api.radar-demo.test",
      "radar-demo.test",
      "Acme API Gateway",
      1,
      1,
    );
    const vpnTargetId = await addTarget(
      scanAcmeId,
      "vpn.radar-demo.test",
      "192.0.2.2",
      "https://vpn.radar-demo.test",
      "radar-demo.test",
      "GlobalProtect Portal",
      0,
      0,
    );
    const initechTargetId = await addTarget(
      scanInitechId,
      "portal.initech.com",
      "198.51.100.42",
      "https://portal.initech.com",
      "initech.com",
      "Initech Employee Portal",
      0,
      1,
    );

    for (const [targetId, port, service, version] of [
      [apiTargetId, 443, "https", "nginx/1.18.0"],
      [vpnTargetId, 443, "https", "Palo Alto VPN"],
      [initechTargetId, 8443, "https-alt", "Apache/2.4.41"],
    ] as const) {
      await db
        .prepare(`INSERT INTO ports (target_id, port, service, version) VALUES ($1, $2, $3, $4)`)
        .run(targetId, port, service, version);
    }

    // Dataset de showcase: 30 hosts, riesgo escalonado y CVEs sintéticas claramente marcadas.
    const demoHosts = [
      ["admin", 10, "Legacy Admin Console", "Apache/2.4.49", 200, 98, "22,80,443", 2],
      ["vpn", 11, "Remote Access Gateway", "nginx/1.18.0", 200, 95, "443,1194", 2],
      ["db-gateway", 12, "Database Gateway", "Apache/2.4.41", 403, 92, "3306,443", 1],
      ["payments", 13, "Payments API", "nginx/1.20.2", 200, 89, "443,8080", 2],
      ["staging", 14, "Staging Environment", "Apache/2.4.46", 200, 86, "80,443", 1],
      ["mail", 15, "Mail Web Portal", "Microsoft-IIS/10.0", 200, 83, "25,443", 1],
      ["files", 16, "File Transfer Portal", "nginx/1.16.1", 200, 80, "21,443", 1],
      ["legacy", 17, "Legacy Application", "Apache/2.2.15", 200, 77, "80", 1],
      ["dev-api", 18, "Developer API", "Node.js/20.10.0", 401, 73, "443,3000", 1],
      ["monitor", 19, "Monitoring Dashboard", "Grafana/9.2.0", 200, 70, "3000", 1],
      ["ci", 20, "CI Runner", "Caddy/2.6.4", 200, 66, "443", 0],
      ["docs", 21, "Documentation Portal", "nginx/1.24.0", 200, 58, "443", 0],
      ["blog", 22, "Engineering Blog", "WordPress/6.4", 200, 52, "443", 1],
      ["status", 23, "Public Status Page", "cloudflare", 200, 45, "443", 0],
      ["cdn", 24, "Static Asset CDN", "cloudflare", 200, 38, "443", 0],
      ["support", 25, "Customer Support", "nginx/1.22.1", 200, 34, "443", 0],
      ["assets", 26, "Assets Host", "nginx/1.24.0", 200, 30, "443", 0],
      ["help", 27, "Help Center", "nginx/1.24.0", 200, 26, "443", 0],
      ["hr", 28, "HR Portal", "Microsoft-IIS/10.0", 200, 24, "443", 0],
      ["auth", 29, "Identity Provider", "Keycloak/22.0", 200, 22, "443", 0],
      ["search", 30, "Search Service", "Elasticsearch/7.17.0", 200, 20, "9200", 0],
      ["redis", 31, "Cache Node", "Desconocido", 0, 18, "6379", 0],
      ["queue", 32, "Message Broker", "Desconocido", 0, 16, "5672", 0],
      ["backup", 33, "Backup Endpoint", "nginx/1.20.0", 200, 15, "443", 0],
      ["dev", 34, "Developer Portal", "Caddy/2.7.6", 200, 13, "443", 0],
      ["mobile-api", 35, "Mobile Backend", "nginx/1.24.0", 200, 12, "443", 0],
      ["edge", 36, "Edge Proxy", "openresty/1.21.4", 200, 10, "443", 0],
      ["sandbox", 37, "Sandbox App", "nginx/1.24.0", 200, 8, "443", 0],
      ["orphan", 38, "Recently Discovered Host", "nginx/1.24.0", 200, 6, "443", 0],
      ["fresh", 40, "New Customer Portal", "nginx/1.24.0", 200, 5, "443", 0],
    ] as const;

    const currentScan = await db
      .prepare(
        `
      INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root, created_at, last_activity_at, delta_attempted_at, terminal_event_emitted_at)
      VALUES ($1, $2, $3, 'completed', 'radar-demo.test', '2026-12-01T12:00:00Z', '2026-12-01T12:00:00Z', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
      RETURNING id
    `,
      )
      .get<{ id: number }>(tenantCompany.id, ownerAcmeId, orgAcme.id);
    if (!currentScan) throw new Error("No se pudo crear el scan actual de demo");
    await db
      .prepare("UPDATE scans SET created_at = $1 WHERE id = $2")
      .run("2026-11-24T12:00:00Z", scanAcmeId);
    await db
      .prepare("UPDATE scans SET created_at = $1 WHERE id = $2")
      .run("2026-11-23T12:00:00Z", scanInitechId);

    await db
      .prepare(
        `
      INSERT INTO targets (scan_id, host, ip, url, root_domain, title, whois_raw, infra_type, query, webserver, status_code, scan_status, cdn, action, hsts, csp, xfo, nosniff, priority, app_status, is_server_trustful, analysis_phase, analysis_state, analysis_confidence, evidence_json)
      SELECT $1, host, ip, url, root_domain, title, whois_raw, infra_type, query, webserver, status_code, scan_status, cdn, action, hsts, csp, xfo, nosniff, priority, app_status, is_server_trustful, analysis_phase, analysis_state, analysis_confidence, evidence_json
      FROM targets WHERE scan_id = $2
    `,
      )
      .run(currentScan.id, scanAcmeId);

    await db
      .prepare(
        `
      INSERT INTO infrastructure (scan_id, ip, asn, asn_owner, country, region, org, asname, reverse, hosting, iscloud, isproxy)
      SELECT $1, ip, asn, asn_owner, country, region, org, asname, reverse, hosting, iscloud, isproxy
      FROM infrastructure WHERE scan_id = $2
      ON CONFLICT (scan_id, ip) DO NOTHING
    `,
      )
      .run(currentScan.id, scanAcmeId);
    await db
      .prepare(
        `
      INSERT INTO ports (target_id, port, protocol, transport, service, version)
      SELECT current_target.id, old_port.port, old_port.protocol, old_port.transport, old_port.service, old_port.version
      FROM targets old_target
      JOIN targets current_target ON current_target.scan_id = $1 AND current_target.host = old_target.host
      JOIN ports old_port ON old_port.target_id = old_target.id
      WHERE old_target.scan_id = $2
    `,
      )
      .run(currentScan.id, scanAcmeId);
    await db
      .prepare(
        `
      INSERT INTO http_stack (target_id, name, version)
      SELECT current_target.id, old_stack.name, old_stack.version
      FROM targets old_target
      JOIN targets current_target ON current_target.scan_id = $1 AND current_target.host = old_target.host
      JOIN http_stack old_stack ON old_stack.target_id = old_target.id
      WHERE old_target.scan_id = $2
    `,
      )
      .run(currentScan.id, scanAcmeId);
    await db
      .prepare(
        `
      INSERT INTO http_attempts (target_id, ordinal, kind, method, request_header, status_code, size_bytes, size_complete, error, attempted_at)
      SELECT current_target.id, old_attempt.ordinal, old_attempt.kind, old_attempt.method, old_attempt.request_header, old_attempt.status_code, old_attempt.size_bytes, old_attempt.size_complete, old_attempt.error, old_attempt.attempted_at
      FROM targets old_target
      JOIN targets current_target ON current_target.scan_id = $1 AND current_target.host = old_target.host
      JOIN http_attempts old_attempt ON old_attempt.target_id = old_target.id
      WHERE old_target.scan_id = $2
    `,
      )
      .run(currentScan.id, scanAcmeId);

    await db
      .prepare(
        `
      INSERT INTO targets (scan_id, host, ip, url, root_domain, title, whois_raw, infra_type, query, webserver, status_code, scan_status, cdn, action, hsts, csp, xfo, nosniff, priority, app_status, is_server_trustful, analysis_phase, analysis_state, analysis_confidence, evidence_json)
      VALUES ($1, 'retired-api.radar-demo.test', '198.51.100.39', 'https://retired-api.radar-demo.test', 'radar-demo.test', 'Retired API endpoint', 'Synthetic WHOIS demo evidence', 0, 'retired-api', 'nginx/1.18.0', 410, 'DONE', 0, 0, 1, 1, 1, 1, 42, 1, 1, 3, 'complete', 'medium', '{"dns":true,"asn":true,"http":true,"whois":true,"nmap":true,"whatweb":true}')
    `,
      )
      .run(scanAcmeId);
    // El snapshot anterior contiene una versión inicial; el actual agrega 30 assets.
    for (const [index, hostData] of demoHosts.entries()) {
      const [subdomain, ipSuffix, title, banner, status, priority, portList, cveCount] = hostData;
      const host = `${subdomain}.radar-demo.test`;
      const ip = `198.51.100.${ipSuffix}`;
      const cdn = ["docs", "blog", "status", "cdn", "assets"].includes(subdomain) ? 1 : 0;
      const hsts = priority < 60 ? 1 : index % 2;
      const target = await db
        .prepare(
          `
        INSERT INTO targets (scan_id, host, ip, url, root_domain, title, whois_raw, infra_type, query, webserver, status_code, scan_status, cdn, action, hsts, csp, xfo, nosniff, priority, app_status, is_server_trustful, analysis_phase, analysis_state, analysis_confidence, evidence_json)
        VALUES ($1, $2, $3, $4, 'radar-demo.test', $5, 'Synthetic WHOIS demo evidence', $6, $7, $8, $9, 'DONE', $10, $11, $12, $13, $14, $15, $16, $17, 1, $18, $19, $20, $21)
        RETURNING id
      `,
        )
        .get<{ id: number }>(
          currentScan.id,
          host,
          ip,
          status > 0 ? `https://${host}` : null,
          title,
          cdn ? 1 : 0,
          subdomain,
          banner,
          status,
          cdn,
          priority > 75 ? 1 : 0,
          hsts,
          hsts,
          hsts,
          hsts,
          priority,
          status > 0 ? 1 : 0,
          status === 0 ? 2 : 3,
          status === 0 ? "partial" : "complete",
          priority > 75 ? "high" : priority > 35 ? "medium" : "low",
          JSON.stringify({
            dns: true,
            asn: true,
            http: status > 0,
            whois: true,
            nmap: true,
            whatweb: status > 0,
          }),
        );
      if (!target) throw new Error(`No se pudo insertar host demo ${host}`);

      await db
        .prepare(
          `
        INSERT INTO infrastructure (scan_id, ip, asn, asn_owner, country, region, org, asname, reverse, hosting, iscloud, isproxy, ip_api_enriched)
        VALUES ($1, $2, $3, $4, 'US', 'California', $4, $3, $5, 1, $6, 0, 1)
        ON CONFLICT (scan_id, ip) DO NOTHING
      `,
        )
        .run(
          currentScan.id,
          ip,
          cdn ? "AS13335" : "AS64500",
          cdn ? "Cloudflare Demo Edge" : "Synthetic Demo Hosting",
          `ptr-${subdomain}.radar-demo.test`,
          cdn,
        );

      for (const port of portList.split(",")) {
        const portNumber = Number(port);
        await db
          .prepare(
            `
          INSERT INTO ports (target_id, port, protocol, transport, service, version)
          VALUES ($1, $2, 6, 0, $3, $4)
        `,
          )
          .run(target.id, portNumber, portNumber === 443 ? "https" : "exposed-service", banner);
      }
      await db
        .prepare(
          `
        INSERT INTO http_stack (target_id, name, version) VALUES ($1, $2, $3)
      `,
        )
        .run(target.id, banner.split("/")[0] ?? banner, banner.split("/")[1] ?? null);
      await db
        .prepare(
          `
        INSERT INTO http_attempts (target_id, ordinal, kind, method, request_header, status_code, size_bytes, size_complete, attempted_at)
        VALUES ($1, 0, 'baseline', 'GET', NULL, $2, 1536, 1, '2026-12-01T12:00:00Z')
      `,
        )
        .run(target.id, status || null);

      const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
      for (let cveIndex = 0; cveIndex < cveCount; cveIndex++) {
        const severity =
          priority >= 90
            ? "CRITICAL"
            : priority >= 70
              ? "HIGH"
              : priority >= 45
                ? "MEDIUM"
                : severities[(index + cveIndex) % severities.length]!;
        const cvss =
          severity === "CRITICAL"
            ? 9.8
            : severity === "HIGH"
              ? 8.1
              : severity === "MEDIUM"
                ? 5.6
                : 3.1;
        const cveId = `CVE-2026-9${String(index * 10 + cveIndex + 1).padStart(4, "0")}`;
        const vulnerability: VulnerabilityRecord = {
          cve_id: cveId,
          severity,
          score: cvss,
          description: `[SYNTHETIC DEMO CVE] ${severity} sample finding for ${host}; not a real NVD advisory.`,
        };
        await db
          .prepare(
            `
          INSERT INTO vulnerabilities (target_id, cve_id, severity, score, description)
          VALUES ($1, $2, $3, $4, $5)
        `,
          )
          .run(
            target.id,
            vulnerability.cve_id,
            vulnerability.severity,
            vulnerability.score,
            vulnerability.description,
          );
      }
    }

    const changes = [
      ["fresh.radar-demo.test", ChangeType.ADDED, "asset", null, "newly discovered"],
      ["orphan.radar-demo.test", ChangeType.ADDED, "asset", null, "newly discovered"],
      ["retired-api.radar-demo.test", ChangeType.REMOVED, "asset", "present", null],
      ["admin.radar-demo.test", ChangeType.MUTATION, "priority", "72", "98"],
      [
        "payments.radar-demo.test",
        ChangeType.MUTATION,
        "webserver",
        "nginx/1.18.0",
        "nginx/1.20.2",
      ],
      ["vpn.radar-demo.test", ChangeType.MUTATION, "vulnerabilities", "1", "2"],
      ["staging.radar-demo.test", ChangeType.MUTATION, "status_code", "302", "200"],
      ["db-gateway.radar-demo.test", ChangeType.MUTATION, "open_ports", "443", "3306,443"],
      ["docs.radar-demo.test", ChangeType.MUTATION, "cdn", "0", "1"],
    ] as const;
    for (const [host, changeType, field, oldValue, newValue] of changes) {
      await db
        .prepare(
          `
        INSERT INTO scan_changes (scan_id, host, change_type, field_changed, old_value, new_value, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, '2026-12-01T12:00:00Z')
      `,
        )
        .run(currentScan.id, host, changeType, field, oldValue, newValue);
    }

    void platformAdminId;
  });

  console.log("Seed PostgreSQL creado. Password universal: Password123!");
}

runSeed().catch((error: unknown): void => {
  console.error(error);
  process.exitCode = 1;
});
