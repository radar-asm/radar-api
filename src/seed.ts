import { db, initializeDatabase } from "../infra/db";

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
      VALUES ('Acme Corp Internal', 'company_internal', 'premium') RETURNING id
    `,
      )
      .get<{ id: number }>();
    const tenantMssp = await db
      .prepare(
        `
      INSERT INTO tenants (name, tenant_type, plan_tier)
      VALUES ('CyberSec MSSP Ltd', 'mssp_auditor', 'premium') RETURNING id
    `,
      )
      .get<{ id: number }>();
    if (!tenantCompany || !tenantMssp) throw new Error("No se pudieron crear tenants de seed");

    const orgAcme = await db
      .prepare(
        `
      INSERT INTO organizations (name, root_domain, verified)
      VALUES ('Acme Corporation', 'acme.com', 1) RETURNING id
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
        "acme.com",
        "MarkMonitor Inc.",
        "1997-01-15",
        "2028-01-15",
        "ns1.acme.com, ns2.acme.com",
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
    const ownerAcmeId = await addUser(tenantCompany.id, "owner@acme.com");
    const employeeAcmeId = await addUser(tenantCompany.id, "employee@acme.com");
    const auditorAloneId = await addUser(tenantMssp.id, "auditor-alone@mssp.com");
    const auditorGuestId = await addUser(tenantMssp.id, "auditor-guest@mssp.com");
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
    const auditorMultiId = await addUser(tenantMssp.id, "multi-auditor@mssp.com");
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
    await link(tenantMssp.id, orgAcme.id, auditorGuestId, "external_auditor", ownerAcmeId);
    await link(tenantInitech.id, orgInitech.id, ownerInitechId, "internal_owner");
    await link(tenantMssp.id, orgAcme.id, auditorMultiId, "external_auditor", ownerAcmeId);
    await link(tenantMssp.id, orgInitech.id, auditorMultiId, "external_auditor", ownerInitechId);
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
    const scanAcmeId = await addScan(tenantCompany.id, ownerAcmeId, orgAcme.id, "acme.com");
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
      "api.acme.com",
      "192.0.2.1",
      "https://api.acme.com",
      "acme.com",
      "Acme API Gateway",
      1,
      1,
    );
    const vpnTargetId = await addTarget(
      scanAcmeId,
      "vpn.acme.com",
      "192.0.2.2",
      "https://vpn.acme.com",
      "acme.com",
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
    void platformAdminId;
    void auditorAloneId;
  });

  console.log("Seed PostgreSQL creado. Password universal: Password123!");
}

runSeed().catch((error: unknown): void => {
  console.error(error);
  process.exitCode = 1;
});
