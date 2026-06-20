export const closedSchemaTables = `
  CREATE TABLE IF NOT EXISTS scan_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    host TEXT,
    change_type INTEGER, -- 1 = ADDED, 2 = REMOVED, 3 = MUTATION
    field_changed TEXT,  
    old_value TEXT,
    new_value TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
  );
  
  CREATE INDEX IF NOT EXISTS idx_scan_changes_scan_id ON scan_changes(scan_id); 

  CREATE TABLE IF NOT EXISTS tenants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    plan_tier TEXT DEFAULT 'free',
    stripe_customer_id TEXT,
    tenant_type TEXT DEFAULT 'company_internal', -- 🟢 Definido nativamente desde el inicio
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    root_domain TEXT NOT NULL UNIQUE,
    verified BOOLEAN DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'viewer',
    status TEXT DEFAULT 'active',
    FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS tenant_organizations (
    tenant_id INTEGER NOT NULL,
    organization_id INTEGER NOT NULL,
    granted_role TEXT DEFAULT 'external_auditor',
    PRIMARY KEY (tenant_id, organization_id),
    FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    FOREIGN KEY(organization_id) REFERENCES organizations(id) ON DELETE CASCADE
  );
`;
