export const closedSchemaTables = `
  -- 1. TABLA MADRE: TENANTS (Inquilinos / Clientes del SaaS)
  CREATE TABLE IF NOT EXISTS tenants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    plan_tier TEXT DEFAULT 'free',
    stripe_customer_id TEXT,
    tenant_type TEXT DEFAULT 'company_internal',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  -- 2. TABLA: ORGANIZATIONS (Empresas / Objetivos raíces a auditar)
  CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    root_domain TEXT NOT NULL UNIQUE,
    verified BOOLEAN DEFAULT 0,
    verification_token TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  -- 3. TABLA INTERMEDIA: TENANT_ORGANIZATIONS (Control de acceso Multi-Tenant)
CREATE TABLE IF NOT EXISTS tenant_organizations (
  tenant_id INTEGER NOT NULL,
  organization_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  granted_role TEXT DEFAULT 'viewer', -- 'internal_owner', 'external_auditor', 'viewer', 'banned'
  invited_by INTEGER,                 -- Audit Trail: user_id del admin que lo autorizó
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,

  -- Clave primaria Compuesta de 3 columnas
  PRIMARY KEY (tenant_id, organization_id, user_id),

  -- Claves foráneas
  FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY(organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY(invited_by) REFERENCES users(id) ON DELETE SET NULL
);

  -- 3.1 TABLA: INVITATIONS (Invitaciones para usuarios externos)
  CREATE TABLE IF NOT EXISTS invitations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL,
    organization_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    role TEXT DEFAULT 'viewer',
    invited_by INTEGER,
    status TEXT DEFAULT 'PENDING',
    accepted INTEGER DEFAULT 0,
    accepted_by INTEGER,
    expires_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    FOREIGN KEY(organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
    FOREIGN KEY(invited_by) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY(accepted_by) REFERENCES users(id) ON DELETE SET NULL
  );

  -- 4. TABLA: USERS (Usuarios del sistema)
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'user',--'user'|'platform_admin','support'
    status TEXT DEFAULT 'unverified',
    FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
  );

  -- 5. TABLA CONTROLADORA: SCANS (Registro global de ejecuciones de escaneo)
  CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL,
    user_id INTEGER,
    organization_id INTEGER,
    status TEXT DEFAULT 'running',
    target_root TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations(id)
  );

  -- 6. TABLA: INFRASTRUCTURE (Datos de red y OSINT por IP mapeada)
  CREATE TABLE IF NOT EXISTS infrastructure (
    scan_id INTEGER,
    ip TEXT,
    asn TEXT,
    asn_owner TEXT,
    country TEXT,
    region TEXT,                     -- Acoplado dinámicamente
    org TEXT,                        -- Acoplado dinámicamente
    asname TEXT,                     -- Acoplado dinámicamente
    reverse TEXT,                    -- Acoplado dinámicamente
    hosting INTEGER DEFAULT 0,       -- Acoplado dinámicamente (Boolean 0/1)
    isCloud INTEGER DEFAULT 0,       -- Acoplado dinámicamente (Boolean 0/1)
    isProxy INTEGER DEFAULT 0,       -- Acoplado dinámicamente (Boolean 0/1)
    ip_api_enriched INTEGER DEFAULT 0,
    ip_api_enriched_at DATETIME,
    last_updated DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (scan_id, ip),
    FOREIGN KEY(scan_id) REFERENCES scans(id)
  );

  -- 7. TABLA: WHOIS_DATA (Metadatos de dominios)
  CREATE TABLE IF NOT EXISTS whois_data (
    root_domain TEXT PRIMARY KEY,
    registrar TEXT,
    creationDate TEXT,
    expirationDate TEXT,
    nameServers TEXT,
    raw TEXT,
    emails TEXT
  );

  -- 8. TABLA CRÍTICA: TARGETS (Subdominios individuales descubiertos)
CREATE TABLE IF NOT EXISTS targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL,
  host TEXT NOT NULL,
  ip TEXT,
  url TEXT,
  root_domain TEXT,
  title TEXT,
  whois_raw TEXT,
  infra_type INTEGER,
  query TEXT,
  webserver TEXT,
  status_code INTEGER,
  scan_status TEXT DEFAULT 'PENDING',
  cdn INTEGER DEFAULT 0,
  action INTEGER DEFAULT 0,
  hsts BOOLEAN DEFAULT 0,
  csp BOOLEAN DEFAULT 0,
  xfo BOOLEAN DEFAULT 0,
  nosniff BOOLEAN DEFAULT 0,
  priority INTEGER DEFAULT 0,
  app_status INTEGER DEFAULT 0,
  is_server_trustful INTEGER DEFAULT 1,
  analysis_phase INTEGER DEFAULT 0,
  analysis_state TEXT DEFAULT 'partial',
  analysis_confidence TEXT DEFAULT 'low',
  evidence_json TEXT,
  
  -- Solo dos claves foráneas simples e independientes:
  FOREIGN KEY(root_domain) REFERENCES whois_data(root_domain),
  FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

  -- 9. TABLA: PORTS (Puertos e infraestructura de red por target)
  CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    port INTEGER NOT NULL,
    protocol INTEGER,
    transport INTEGER,
    service TEXT,
    version TEXT,
    FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE
  );

  -- 10. TABLA: HTTP_STACK (Tecnologías de software detectadas)
  CREATE TABLE IF NOT EXISTS http_stack (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    version TEXT,
    FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE
  );

  -- 11. TABLA: SCAN_CHANGES (Historial de mutaciones para Diffing)
  CREATE TABLE IF NOT EXISTS scan_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    host TEXT NOT NULL,
    change_type INTEGER, -- 1 = ADDED, 2 = REMOVED, 3 = MUTATION
    field_changed TEXT,  
    old_value TEXT,
    new_value TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
  );
  
  -- 12. ÍNDICE DE PERFORMANCE
  CREATE INDEX IF NOT EXISTS idx_scan_changes_scan_id ON scan_changes(scan_id); 
`;
