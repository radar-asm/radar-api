import type { PostgresDatabase } from "../../infra/postgres";
import type { DeltaFilters } from "./deltaContract";

export type DeltaScanInfo = {
  targetRoot: string;
  tenantId: number;
};

export type DeltaTargetSnapshot = {
  host: string;
  [field: string]: unknown;
};

export type DeltaChange = {
  host: string;
  changeType: 1 | 2 | 3;
  field: string | null;
  oldValue: string | null;
  newValue: string | null;
};

export class PostgresDeltaRepository {
  constructor(private db: PostgresDatabase) {}

  async getScanInfo(scanId: number): Promise<DeltaScanInfo | null> {
    const scan = await this.db
      .prepare(
        'SELECT target_root AS "targetRoot", tenant_id AS "tenantId" FROM scans WHERE id = $1',
      )
      .get<DeltaScanInfo>(scanId);
    return scan ?? null;
  }

  async getPreviousScanId(scanInfo: DeltaScanInfo, currentScanId: number): Promise<number | null> {
    const previousScan = await this.db
      .prepare(
        `SELECT id FROM scans
         WHERE target_root = $1 AND tenant_id = $2
           AND id < $3 AND status = 'completed'
         ORDER BY created_at DESC LIMIT 1`,
      )
      .get<{ id: number }>(scanInfo.targetRoot, scanInfo.tenantId, currentScanId);
    return previousScan?.id ?? null;
  }

  async getTargetsForScan(scanId: number): Promise<DeltaTargetSnapshot[]> {
    return this.db
      .prepare(
        `SELECT host, ip, status_code, webserver, app_status, title
         FROM targets WHERE scan_id = $1`,
      )
      .all<DeltaTargetSnapshot>(scanId);
  }

  async saveChangesForScan(scanId: number, changes: DeltaChange[]): Promise<void> {
    await this.db.transaction(async (): Promise<void> => {
      await this.db.prepare("DELETE FROM scan_changes WHERE scan_id = $1").run(scanId);
      const statement = this.db.prepare(
        `INSERT INTO scan_changes
          (scan_id, host, change_type, field_changed, old_value, new_value)
         VALUES ($1, $2, $3, $4, $5, $6)`,
      );
      for (const change of changes) {
        await statement.run(
          scanId,
          change.host,
          change.changeType,
          change.field,
          change.oldValue,
          change.newValue,
        );
      }
    });
  }

  async getFilteredChanges(
    scanId: number,
    filters?: DeltaFilters,
  ): Promise<
    Array<{
      host: string;
      changeType: number;
      field: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }>
  > {
    let query = `
            SELECT host, change_type AS "changeType", field_changed AS field,
              old_value AS "oldValue", new_value AS "newValue", created_at AS "createdAt"
      FROM scan_changes
            WHERE scan_id = $1
    `;
    const params: Array<number | string> = [scanId];

    if (filters?.app_status?.length) {
      const startIndex = params.length + 1;
      const placeholders = filters.app_status
        .map((_, index): string => `$${startIndex + index}`)
        .join(",");
      query += ` AND (field_changed = 'app_status' AND new_value IN (${placeholders}))`;
      params.push(...filters.app_status.map(String));
    }

    if (filters?.webservers?.length) {
      const startIndex = params.length + 1;
      const placeholders = filters.webservers
        .map((_, index): string => `$${startIndex + index}`)
        .join(",");
      query += ` AND (field_changed = 'webserver' AND new_value IN (${placeholders}))`;
      params.push(...filters.webservers.map(String));
    }

    query += " ORDER BY id ASC";
    return this.db.prepare(query).all<{
      host: string;
      changeType: number;
      field: string | null;
      oldValue: string | null;
      newValue: string | null;
      createdAt: string;
    }>(...params);
  }
  async getInfrastructureSummary(
    organizationId: number,
    tenantId: number,
    userId: number,
  ): Promise<{
    totalScans: number;
    phase3Scans: number;
    totalChanges: number;
    categories: Array<{ category: string; count: number }>;
  } | null> {
    const membership = await this.db
      .prepare(
        `SELECT 1 AS valid
         FROM tenant_organizations
         WHERE organization_id = $1
           AND tenant_id = $2
           AND user_id = $3
           AND granted_role IN ('internal_owner', 'external_auditor', 'viewer')
         LIMIT 1`,
      )
      .get<{ valid: number }>(organizationId, tenantId, userId);
    if (!membership) return null;

    const totals = await this.db
      .prepare(
        `SELECT
          COUNT(*)::INTEGER AS "totalScans",
          COUNT(*) FILTER (
            WHERE EXISTS (
              SELECT 1
              FROM targets t
              WHERE t.scan_id = s.id
                AND t.analysis_phase >= 3
                AND t.analysis_state = 'complete'
            )
          )::INTEGER AS "phase3Scans"
         FROM scans s
         WHERE s.organization_id = $1
           AND s.tenant_id = $2
           AND s.status = 'completed'`,
      )
      .get<{ totalScans: number; phase3Scans: number }>(organizationId, tenantId);

    const totalChangesRow = await this.db
      .prepare(
        `SELECT COUNT(*)::INTEGER AS "totalChanges"
         FROM scan_changes sc
         JOIN scans s ON s.id = sc.scan_id
         WHERE s.organization_id = $1
           AND s.tenant_id = $2
           AND s.status = 'completed'`,
      )
      .get<{ totalChanges: number }>(organizationId, tenantId);

    const categories = await this.db
      .prepare(
        `SELECT
          CASE
            WHEN sc.change_type = 1 THEN 'host.discovered'
            WHEN sc.change_type = 2 THEN 'host.removed'
            WHEN sc.field_changed = 'ports' THEN 'ports.changed'
            WHEN sc.field_changed = 'http_stack' THEN 'technology.changed'
            WHEN sc.field_changed = 'vulnerabilities' THEN 'vulnerabilities.changed'
            WHEN sc.field_changed IN ('hsts', 'csp', 'xfo', 'nosniff') THEN 'security_headers.changed'
            WHEN sc.field_changed = 'ip' THEN 'network.ip_changed'
            WHEN sc.field_changed IN (
              'asn', 'asn_owner', 'country', 'iscloud', 'isproxy', 'hosting',
              'org', 'asname', 'region', 'reverse'
            ) THEN 'infrastructure.changed'
            WHEN sc.field_changed IN (
              'webserver', 'status_code', 'title', 'app_status', 'cdn', 'infra_type'
            ) THEN 'http_metadata.changed'
            ELSE 'unclassified.changed'
          END AS category,
          COUNT(*)::INTEGER AS count
         FROM scan_changes sc
         JOIN scans s ON s.id = sc.scan_id
         WHERE s.organization_id = $1
           AND s.tenant_id = $2
           AND s.status = 'completed'
         GROUP BY category
         ORDER BY count DESC, category ASC
         LIMIT 10`,
      )
      .all<{ category: string; count: number }>(organizationId, tenantId);

    return {
      totalScans: totals?.totalScans ?? 0,
      phase3Scans: totals?.phase3Scans ?? 0,
      totalChanges: totalChangesRow?.totalChanges ?? 0,
      categories,
    };
  }
}
