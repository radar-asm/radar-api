export const closedSchemaTables = `
  CREATE TABLE IF NOT EXISTS scan_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    host TEXT,
    change_type INTEGER, -- 1 = ADDED, 2 = REMOVED, 3 = MUTATION
    field_changed TEXT,  -- 'ip', 'status_code', 'webserver', etc.
    old_value TEXT,
    new_value TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
  );
  
  -- Añadimos un índice para que la búsqueda por scan_id en el endpoint vuele
  CREATE INDEX IF NOT EXISTS idx_scan_changes_scan_id ON scan_changes(scan_id);
`;
