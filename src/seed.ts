import { db } from "../infra/db";

async function runSeed(): Promise<void> {
  console.log("🌱 Generando base de datos completa con Mocks (usando Bun Native APIs)...");

  // Native Bun hashing
  const passwordHash = await Bun.password.hash("Password123!", {
    algorithm: "bcrypt",
    cost: 10,
  });

  // 0. WIPE TOTAL DE LA BASE DE DATOS
  db.exec(`
    PRAGMA foreign_keys = OFF;   
    DELETE FROM ports;
    DELETE FROM targets;
    DELETE FROM infrastructure;
    DELETE FROM scans;
    DELETE FROM tenant_organizations;
    DELETE FROM users;
    DELETE FROM whois_data;
    DELETE FROM organizations;
    DELETE FROM tenants;

    -- Reiniciar los contadores de IDs Autoincrementales
    DELETE FROM sqlite_sequence;

    PRAGMA foreign_keys = ON;
  `);

  // 1. TENANTS
  const tenantCompany = db
    .prepare(
      `
    INSERT INTO tenants (name, tenant_type, plan_tier) 
    VALUES ('Acme Corp Internal', 'company_internal', 'premium') 
    RETURNING id
  `,
    )
    .get() as { id: number };

  const tenantMSSP = db
    .prepare(
      `
    INSERT INTO tenants (name, tenant_type, plan_tier) 
    VALUES ('CyberSec MSSP Ltd', 'mssp_auditor', 'premium') 
    RETURNING id
  `,
    )
    .get() as { id: number };

  // 2. ORGANIZACIÓN Y WHOIS
  const orgAcme = db
    .prepare(
      `
    INSERT INTO organizations (name, root_domain, verified) 
    VALUES ('Acme Corporation', 'acme.com', 1) 
    RETURNING id
  `,
    )
    .get() as { id: number };

  db.prepare(
    `
    INSERT INTO whois_data (root_domain, registrar, creationDate, expirationDate, nameServers, raw)
    VALUES ('acme.com', 'MarkMonitor Inc.', '1997-01-15', '2028-01-15', 'ns1.acme.com, ns2.acme.com', 'Raw WHOIS Data...')
  `,
  ).run();

  // 3. USUARIOS (Todos 'active' y contraseñas procesadas con Bun.password)
  const userAdmin = db
    .prepare(
      `
    INSERT INTO users (tenant_id, email, password_hash, role, status) 
    VALUES (?, 'admin@platform.com', ?, 'platform_admin', 'active') 
    RETURNING id
  `,
    )
    .get(tenantCompany.id, passwordHash) as { id: number };

  const userOwner = db
    .prepare(
      `
    INSERT INTO users (tenant_id, email, password_hash, role, status) 
    VALUES (?, 'owner@acme.com', ?, 'user', 'active') 
    RETURNING id
  `,
    )
    .get(tenantCompany.id, passwordHash) as { id: number };

  const userMember = db
    .prepare(
      `
    INSERT INTO users (tenant_id, email, password_hash, role, status) 
    VALUES (?, 'employee@acme.com', ?, 'user', 'active') 
    RETURNING id
  `,
    )
    .get(tenantCompany.id, passwordHash) as { id: number };

  const userMSSPAlone = db
    .prepare(
      `
    INSERT INTO users (tenant_id, email, password_hash, role, status) 
    VALUES (?, 'auditor-alone@mssp.com', ?, 'user', 'active') 
    RETURNING id
  `,
    )
    .get(tenantMSSP.id, passwordHash) as { id: number };

  const userMSSPGuest = db
    .prepare(
      `
    INSERT INTO users (tenant_id, email, password_hash, role, status) 
    VALUES (?, 'auditor-guest@mssp.com', ?, 'user', 'active') 
    RETURNING id
  `,
    )
    .get(tenantMSSP.id, passwordHash) as { id: number };

  // 4. RBAC (tenant_organizations)
  db.prepare(
    `
    INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) 
    VALUES (?, ?, ?, 'internal_owner')
  `,
  ).run(tenantCompany.id, orgAcme.id, userOwner.id);

  db.prepare(
    `
    INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) 
    VALUES (?, ?, ?, 'viewer')
  `,
  ).run(tenantCompany.id, orgAcme.id, userMember.id);

  db.prepare(
    `
    INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role, invited_by) 
    VALUES (?, ?, ?, 'external_auditor', ?)
  `,
  ).run(tenantMSSP.id, orgAcme.id, userMSSPGuest.id, userOwner.id);

  // 5. MOCKS DE ESCANEO
  const scan = db
    .prepare(
      `
    INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root) 
    VALUES (?, ?, ?, 'completed', 'acme.com') 
    RETURNING id
  `,
    )
    .get(tenantCompany.id, userOwner.id, orgAcme.id) as { id: number };

  db.prepare(
    `
    INSERT INTO infrastructure (scan_id, ip, asn, asn_owner, country, hosting, isCloud)
    VALUES (?, '192.0.2.1', 'AS13335', 'Cloudflare Inc.', 'US', 1, 1)
  `,
  ).run(scan.id);

  const target1 = db
    .prepare(
      `
    INSERT INTO targets (scan_id, host, ip, url, root_domain, title, status_code, scan_status, cdn, hsts)
    VALUES (?, 'api.acme.com', '192.0.2.1', 'https://api.acme.com', 'acme.com', 'Acme API Gateway', 200, 'DONE', 1, 1)
    RETURNING id
  `,
    )
    .get(scan.id) as { id: number };

  const target2 = db
    .prepare(
      `
    INSERT INTO targets (scan_id, host, ip, url, root_domain, title, status_code, scan_status, cdn, hsts)
    VALUES (?, 'vpn.acme.com', '192.0.2.2', 'https://vpn.acme.com', 'acme.com', 'GlobalProtect Portal', 200, 'DONE', 0, 0)
    RETURNING id
  `,
    )
    .get(scan.id) as { id: number };

  db.prepare(
    `
    INSERT INTO ports (target_id, port, service, version) 
    VALUES (?, 443, 'https', 'nginx/1.18.0')
  `,
  ).run(target1.id);

  db.prepare(
    `
    INSERT INTO ports (target_id, port, service, version) 
    VALUES (?, 443, 'https', 'Palo Alto VPN')
  `,
  ).run(target2.id);

  // ==========================================
  // NUEVO ESCENARIO: SEGUNDA ORGANIZACIÓN Y MULTI-AUDITOR
  // ==========================================

  // 1. Tenant de la segunda empresa
  const tenantInitech = db
    .prepare(
      `
    INSERT INTO tenants (name, tenant_type, plan_tier) 
    VALUES ('Initech Systems', 'company_internal', 'premium') 
    RETURNING id
  `,
    )
    .get() as { id: number };

  // 2. Organización Initech
  const orgInitech = db
    .prepare(
      `
    INSERT INTO organizations (name, root_domain, verified) 
    VALUES ('Initech Systems', 'initech.com', 1) 
    RETURNING id
  `,
    )
    .get() as { id: number };

  db.prepare(
    `
    INSERT INTO whois_data (root_domain, registrar, creationDate, expirationDate, nameServers, raw)
    VALUES ('initech.com', 'GoDaddy LLC', '2005-03-10', '2029-03-10', 'ns1.initech.com, ns2.initech.com', 'Raw WHOIS Data...')
  `,
  ).run();

  // 3. Owner de Initech
  const userInitechOwner = db
    .prepare(
      `
    INSERT INTO users (tenant_id, email, password_hash, role, status) 
    VALUES (?, 'owner@initech.com', ?, 'user', 'active') 
    RETURNING id
  `,
    )
    .get(tenantInitech.id, passwordHash) as { id: number };

  // 4. Nuevo MSSP Auditor (Asignado a MÚLTIPLES organizaciones)
  const userMSSPMulti = db
    .prepare(
      `
    INSERT INTO users (tenant_id, email, password_hash, role, status) 
    VALUES (?, 'multi-auditor@mssp.com', ?, 'user', 'active') 
    RETURNING id
  `,
    )
    .get(tenantMSSP.id, passwordHash) as { id: number };

  // 5. Asignaciones de RBAC en tenant_organizations
  db.prepare(
    `
    INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) 
    VALUES (?, ?, ?, 'internal_owner')
  `,
  ).run(tenantInitech.id, orgInitech.id, userInitechOwner.id);

  db.prepare(
    `
    INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role, invited_by) 
    VALUES (?, ?, ?, 'external_auditor', ?)
  `,
  ).run(tenantMSSP.id, orgAcme.id, userMSSPMulti.id, userOwner.id);

  db.prepare(
    `
    INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role, invited_by) 
    VALUES (?, ?, ?, 'external_auditor', ?)
  `,
  ).run(tenantMSSP.id, orgInitech.id, userMSSPMulti.id, userInitechOwner.id);

  // 6. Escaneo y Targets de MOCK para Initech Systems
  const scanInitech = db
    .prepare(
      `
    INSERT INTO scans (tenant_id, user_id, organization_id, status, target_root) 
    VALUES (?, ?, ?, 'completed', 'initech.com') 
    RETURNING id
  `,
    )
    .get(tenantInitech.id, userInitechOwner.id, orgInitech.id) as { id: number };

  const targetInitech = db
    .prepare(
      `
    INSERT INTO targets (scan_id, host, ip, url, root_domain, title, status_code, scan_status, cdn, hsts)
    VALUES (?, 'portal.initech.com', '198.51.100.42', 'https://portal.initech.com', 'initech.com', 'Initech Employee Portal', 200, 'DONE', 0, 1)
    RETURNING id
  `,
    )
    .get(scanInitech.id) as { id: number };

  db.prepare(
    `
    INSERT INTO ports (target_id, port, service, version) 
    VALUES (?, 8443, 'https-alt', 'Apache/2.4.41')
  `,
  ).run(targetInitech.id);

  // ==========================================
  // 7. ORGANIZACIÓN REAL DE PRUEBA: SCANME.NMAP.ORG
  // ==========================================
  const orgScanme = db
    .prepare(
      `
    INSERT INTO organizations (name, root_domain, verified) 
    VALUES ('Nmap Scanme', 'nmap.org', 1) 
    RETURNING id
  `,
    )
    .get() as { id: number };

  db.prepare(
    `
    INSERT INTO whois_data (root_domain, registrar, creationDate, expirationDate, nameServers, raw)
    VALUES ('nmap.org', 'Namecheap Inc.', '2001-08-28', '2028-08-28', 'ns1.linode.com, ns2.linode.com', 'Raw WHOIS Data for nmap.org')
  `,
  ).run();

  // Owner de nmap.org
  const userScanmeOwner = db
    .prepare(
      `
    INSERT INTO users (tenant_id, email, password_hash, role, status) 
    VALUES (?, 'owner@nmap.org', ?, 'user', 'active') 
    RETURNING id
  `,
    )
    .get(tenantCompany.id, passwordHash) as { id: number };

  // Viewer / Employee de nmap.org
  const userScanmeEmployee = db
    .prepare(
      `
    INSERT INTO users (tenant_id, email, password_hash, role, status) 
    VALUES (?, 'employee@nmap.org', ?, 'user', 'active') 
    RETURNING id
  `,
    )
    .get(tenantCompany.id, passwordHash) as { id: number };

  // Asignaciones de roles para nmap.org
  db.prepare(
    `
    INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) 
    VALUES (?, ?, ?, 'internal_owner')
  `,
  ).run(tenantCompany.id, orgScanme.id, userScanmeOwner.id);

  db.prepare(
    `
    INSERT INTO tenant_organizations (tenant_id, organization_id, user_id, granted_role) 
    VALUES (?, ?, ?, 'viewer')
  `,
  ).run(tenantCompany.id, orgScanme.id, userScanmeEmployee.id);

  console.log("🚀 Base de datos populada con éxito.");
  console.log("👥 Cuentas creadas:");
  console.log("   - admin@platform.com");
  console.log("   - owner@acme.com");
  console.log("   - owner@nmap.org (internal_owner de nmap.org)");
  console.log("   - employee@nmap.org (viewer de nmap.org)");
  console.log("   - employee@acme.com");
  console.log("   - owner@initech.com");
  console.log("   - auditor-alone@mssp.com");
  console.log("   - auditor-guest@mssp.com");
  console.log("   - multi-auditor@mssp.com");
  console.log("🔑 Password universal: Password123!");
}

runSeed().catch(console.error);
