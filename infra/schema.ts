export const closedSchemaTables = `
  -- 1. TABLA MADRE: TENANTS
  CREATE TABLE IF NOT EXISTS tenants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    plan_tier TEXT DEFAULT 'free' CHECK (plan_tier IN ('free', 'premium')),
    stripe_customer_id TEXT,
    tenant_type TEXT DEFAULT 'company_internal' CHECK (tenant_type IN ('company_internal', 'mssp_auditor')),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  -- 4. TABLA: USERS (Usuarios del sistema)
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'user' CHECK (role IN ('user', 'platform_admin', 'support')),
    status TEXT DEFAULT 'unverified' CHECK (status IN ('active', 'unverified', 'suspended')),
    FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
  );

  -- 3. TABLA: ORGANIZATIONS
  CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    root_domain TEXT NOT NULL UNIQUE,
    verified BOOLEAN DEFAULT 0,
    verification_token TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  -- 3. TABLA INTERMEDIA: TENANT_ORGANIZATIONS (Multi-Tenant RBAC)
  CREATE TABLE IF NOT EXISTS tenant_organizations (
    tenant_id INTEGER NOT NULL,
    organization_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    granted_role TEXT DEFAULT 'viewer' CHECK (granted_role IN ('internal_owner', 'external_auditor', 'viewer', 'banned')),
    invited_by INTEGER,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (tenant_id, organization_id, user_id),

    FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    FOREIGN KEY(organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(invited_by) REFERENCES users(id) ON DELETE SET NULL
  );

  -- 3.1 TABLA: INVITATIONS
  CREATE TABLE IF NOT EXISTS invitations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL,
    organization_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    role TEXT DEFAULT 'viewer' CHECK (role IN ('internal_owner', 'external_auditor', 'viewer')),
    invited_by INTEGER,
    status TEXT DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ACCEPTED', 'EXPIRED', 'REVOKED')),
    accepted INTEGER DEFAULT 0 CHECK (accepted IN (0, 1)),
    accepted_by INTEGER,
    expires_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    FOREIGN KEY(organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
    FOREIGN KEY(invited_by) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY(accepted_by) REFERENCES users(id) ON DELETE SET NULL
  );



  -- 5. TABLA CONTROLADORA: SCANS (Registro global de ejecuciones de escaneo)
  CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL,
    user_id INTEGER,
    organization_id INTEGER,
    status TEXT DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed', 'cancelled')),
    target_root TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations(id)
  );

  -- 6. TABLA: INFRASTRUCTURE
  CREATE TABLE IF NOT EXISTS infrastructure (
    scan_id INTEGER,
    ip TEXT,
    asn TEXT,
    asn_owner TEXT,
    country TEXT,
    region TEXT,
    org TEXT,
    asname TEXT,
    reverse TEXT,
    hosting INTEGER DEFAULT 0 CHECK (hosting IN (0, 1)),
    isCloud INTEGER DEFAULT 0 CHECK (isCloud IN (0, 1)),
    isProxy INTEGER DEFAULT 0 CHECK (isProxy IN (0, 1)),
    ip_api_enriched INTEGER DEFAULT 0 CHECK (ip_api_enriched IN (0, 1)),
    ip_api_enriched_at DATETIME,
    last_updated DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (scan_id, ip),
    FOREIGN KEY(scan_id) REFERENCES scans(id)
  );

  -- 7. TABLA: WHOIS_DATA
  CREATE TABLE IF NOT EXISTS whois_data (
    root_domain TEXT PRIMARY KEY,
    registrar TEXT,
    creationDate TEXT,
    expirationDate TEXT,
    nameServers TEXT,
    raw TEXT,
    emails TEXT
  );

  -- 8. TABLA CRÍTICA: TARGETS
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
    scan_status TEXT DEFAULT 'PENDING' CHECK (scan_status IN ('PENDING', 'PROCESSING', 'DONE', 'FAILED')),
    cdn INTEGER DEFAULT 0 CHECK (cdn IN (0, 1)),
    action INTEGER DEFAULT 0,
    hsts BOOLEAN DEFAULT 0 CHECK (hsts IN (0, 1)),
    csp BOOLEAN DEFAULT 0 CHECK (csp IN (0, 1)),
    xfo BOOLEAN DEFAULT 0 CHECK (xfo IN (0, 1)),
    nosniff BOOLEAN DEFAULT 0 CHECK (nosniff IN (0, 1)),
    priority INTEGER DEFAULT 0,
    app_status INTEGER DEFAULT 0,
    is_server_trustful INTEGER DEFAULT 1 CHECK (is_server_trustful IN (0, 1)),
    analysis_phase INTEGER DEFAULT 0 CHECK (analysis_phase IN (0, 2, 3, 4)),
    analysis_state TEXT DEFAULT 'partial' CHECK (analysis_state IN ('partial', 'complete', 'failed')),
    analysis_confidence TEXT DEFAULT 'low' CHECK (analysis_confidence IN ('low', 'medium', 'high')),
    evidence_json TEXT,
    
    FOREIGN KEY(root_domain) REFERENCES whois_data(root_domain),
    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
  );

  -- 9. TABLA: PORTS
  CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol INTEGER,
    transport INTEGER,
    service TEXT,
    version TEXT,
    FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE
  );

  -- 10. TABLA: HTTP_STACK
  CREATE TABLE IF NOT EXISTS http_stack (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    version TEXT,
    FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE
  );

  -- 10.1 TABLA: HTTP_ATTEMPTS (Evidencia de pruebas HTTP por target y scan)
  CREATE TABLE IF NOT EXISTS http_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    kind TEXT NOT NULL CHECK (kind IN ('baseline', 'header_probe')),
    method TEXT NOT NULL,
    request_header TEXT,
    status_code INTEGER,
    size_bytes INTEGER CHECK (size_bytes IS NULL OR size_bytes >= 0),
    size_complete INTEGER CHECK (size_complete IS NULL OR size_complete IN (0, 1)),
    error TEXT,
    attempted_at TEXT NOT NULL,
    UNIQUE(target_id, ordinal),
    FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_http_attempts_target_id ON http_attempts(target_id);

  -- 11. TABLA: SCAN_CHANGES
  CREATE TABLE IF NOT EXISTS scan_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    host TEXT NOT NULL,
    change_type INTEGER CHECK (change_type IN (1, 2, 3)), -- 1 = ADDED, 2 = REMOVED, 3 = MUTATION
    field_changed TEXT,  
    old_value TEXT,
    new_value TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
  );

  -- 12. ÍNDICE DE PERFORMANCE
  CREATE INDEX IF NOT EXISTS idx_scan_changes_scan_id ON scan_changes(scan_id); 
`;
