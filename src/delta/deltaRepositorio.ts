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

type ChangeTypeItem = {
  typeId: number;
  totalChanges: number;
};
export interface GlobalAnalyticsDTO {
  coverage: {
    totalTargets: number;
    totalScans: number;
    totalIps: number;
  };

  securityPosture: {
    targetsWithCriticalPorts: number;
    criticalPortsPercentage: number;
    targetsWithInsecureHeaders: number;
    insecureHeadersPercentage: number;
    targetsWithoutKnownIssues: number;
  };

  technology: {
    topWebServers: Array<{
      server: string;
      totalTargets: number;
    }>;

    topExposedPorts: Array<{
      port: number;
      service: string | null;
      totalExposed: number;
    }>;
  };

  infrastructure: {
    geoDistribution: Array<{
      country: string;
      totalTargets: number;
      proxyTargets: number;
    }>;
  };

  evolution: {
    changesDetected: number;
    changeTypes: Array<{
      type: string;
      totalChanges: number;
    }>;
    mostChangedFields: Array<{
      field: string;
      totalChanges: number;
    }>;
  };
}

export class PostgresDeltaRepository {
  private cache: GlobalAnalyticsDTO | null = null;
  private lastFetchTime: number = 0;
  private readonly cacheTTLMs: number = 10 * 60 * 1000; // 10 minutos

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

  private readonly LATEST_TARGETS_CTE = `
    WITH latest_targets AS (
      SELECT *
      FROM (
        SELECT
          t.*,
          ROW_NUMBER() OVER (
            PARTITION BY t.host
            ORDER BY t.scan_id DESC
          ) AS rn
        FROM targets t
        INNER JOIN scans s ON s.id = t.scan_id
        WHERE s.status = 'completed'
          AND s.created_at >= CURRENT_TIMESTAMP - INTERVAL '30 days'
      )
      WHERE rn = 1
    )
  `;

  async getDeltaGlobalAnalytics(forceRefresh = false): Promise<GlobalAnalyticsDTO> {
    const now = Date.now();

    if (!forceRefresh && this.cache && now - this.lastFetchTime < this.cacheTTLMs) {
      return this.cache;
    }

    // 1. Coverage
    const sqlCoverage = `
      ${this.LATEST_TARGETS_CTE}
      SELECT
        (SELECT COUNT(*)::INTEGER FROM latest_targets) AS "totalTargets",
        (
          SELECT COUNT(*)
          FROM scans s
          WHERE s.status = 'completed'
            AND s.created_at >= CURRENT_TIMESTAMP - INTERVAL '30 days'
        )::INTEGER AS "totalScans",
        (
          SELECT COUNT(DISTINCT ip)
          FROM latest_targets
          WHERE ip IS NOT NULL AND ip != ''
        )::INTEGER AS "totalIps";
    `;
    const coverage = (await this.db.prepare(sqlCoverage).get()) as {
      totalTargets: number;
      totalScans: number;
      totalIps: number;
    };

    const totalTargetsCount = coverage.totalTargets || 1; // Evita divisiones por 0

    // 2. Postura de Seguridad (Subconsultas puras sin JOIN para evitar multiplicidad de filas)
    const sqlPosture = `
      ${this.LATEST_TARGETS_CTE}
      SELECT
        (
          SELECT COUNT(DISTINCT t.id)
          FROM latest_targets t
          INNER JOIN ports p ON p.target_id = t.id
          WHERE p.port IN (21, 22, 23, 3306, 5432, 6379, 1433, 27017)
        )::INTEGER AS "targetsWithCriticalPorts",

        (
          SELECT COUNT(*)
          FROM latest_targets
          WHERE hsts = 0 OR csp = 0 OR xfo = 0 OR nosniff = 0
        )::INTEGER AS "targetsWithInsecureHeaders",

        (
          SELECT COUNT(*)
          FROM latest_targets t
          WHERE t.hsts = 1 AND t.csp = 1 AND t.xfo = 1 AND t.nosniff = 1
            AND NOT EXISTS (
              SELECT 1 FROM ports p 
              WHERE p.target_id = t.id 
                AND p.port IN (21, 22, 23, 3306, 5432, 6379, 1433, 27017)
            )
        )::INTEGER AS "targetsWithoutKnownIssues";
    `;
    const postureRaw = (await this.db.prepare(sqlPosture).get()) as {
      targetsWithCriticalPorts: number;
      targetsWithInsecureHeaders: number;
      targetsWithoutKnownIssues: number;
    };

    const criticalPortsPercentage = parseFloat(
      ((postureRaw.targetsWithCriticalPorts * 100) / totalTargetsCount).toFixed(1),
    );
    const insecureHeadersPercentage = parseFloat(
      ((postureRaw.targetsWithInsecureHeaders * 100) / totalTargetsCount).toFixed(1),
    );

    // 3. Puertos Expuestos
    const sqlPorts = `
      ${this.LATEST_TARGETS_CTE}
      SELECT
        p.port,
        MAX(p.service) AS service,
        COUNT(DISTINCT p.target_id)::INTEGER AS "totalExposed"
      FROM ports p
      INNER JOIN latest_targets t ON t.id = p.target_id
      WHERE p.port IN (21, 22, 23, 3306, 5432, 6379, 1433, 27017)
      GROUP BY p.port
      ORDER BY "totalExposed" DESC
      LIMIT 10;
    `;
    const topExposedPorts = (await this.db.prepare(sqlPorts).all()) as Array<{
      port: number;
      service: string | null;
      totalExposed: number;
    }>;

    // 4. Web Servers
    const sqlWebServers = `
      ${this.LATEST_TARGETS_CTE}
      SELECT
        webserver AS server,
        COUNT(*)::INTEGER AS "totalTargets"
      FROM latest_targets
      WHERE webserver IS NOT NULL AND webserver != ''
      GROUP BY webserver
      ORDER BY "totalTargets" DESC
      LIMIT 10;
    `;
    const topWebServers = (await this.db.prepare(sqlWebServers).all()) as Array<{
      server: string;
      totalTargets: number;
    }>;

    // 5. Distribución Geográfica
    const sqlGeo = `
      ${this.LATEST_TARGETS_CTE}
      SELECT
        i.country,
        COUNT(DISTINCT t.host)::INTEGER AS "totalTargets",
        COUNT(DISTINCT CASE WHEN i.isProxy = 1 THEN t.host END)::INTEGER AS "proxyTargets"
      FROM latest_targets t
      INNER JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
      WHERE i.country IS NOT NULL AND i.country != ''
      GROUP BY i.country
      ORDER BY "totalTargets" DESC
      LIMIT 15;
    `;
    const geoDistribution = (await this.db.prepare(sqlGeo).all()) as Array<{
      country: string;
      totalTargets: number;
      proxyTargets: number;
    }>;

    // 6. Evolución
    const sqlEvolutionTotal = `
      SELECT COUNT(*)::INTEGER AS "changesDetected"
      FROM scan_changes sc
      INNER JOIN scans s ON s.id = sc.scan_id
      WHERE s.status = 'completed'
        AND sc.created_at >= CURRENT_TIMESTAMP - INTERVAL '30 days';
    `;
    const evolutionTotal = (await this.db.prepare(sqlEvolutionTotal).get()) as {
      changesDetected: number;
    };

    const sqlChangeTypes = `
      SELECT
        sc.change_type AS "typeId",
        COUNT(*)::INTEGER AS "totalChanges"
      FROM scan_changes sc
      INNER JOIN scans s ON s.id = sc.scan_id
      WHERE s.status = 'completed'
        AND sc.created_at >= CURRENT_TIMESTAMP - INTERVAL '30 days'
      GROUP BY sc.change_type
      ORDER BY "totalChanges" DESC;
    `;
    const rawChangeTypes = (await this.db.prepare(sqlChangeTypes).all()) as Array<{
      typeId: number;
      totalChanges: number;
    }>;

    // Mapeo de Enums numéricos a strings semánticos
    const changeTypeMap: Record<number, string> = {
      1: "TARGET_ADDED",
      2: "TARGET_REMOVED",
      3: "TARGET_MODIFIED",
    };

    const changeTypes = rawChangeTypes.map(
      (item: ChangeTypeItem): GlobalAnalyticsDTO["evolution"]["changeTypes"][number] => ({
        type: changeTypeMap[item.typeId] ?? `UNKNOWN_TYPE_${item.typeId}`,
        totalChanges: item.totalChanges,
      }),
    );

    // Filtro estricto para remover nulos e ignorar cadenas vacías
    const sqlMostChangedFields = `
      SELECT
        sc.field_changed AS field,
        COUNT(*)::INTEGER AS "totalChanges"
      FROM scan_changes sc
      INNER JOIN scans s ON s.id = sc.scan_id
      WHERE s.status = 'completed'
        AND sc.created_at >= CURRENT_TIMESTAMP - INTERVAL '30 days'
        AND sc.field_changed IS NOT NULL
        AND sc.field_changed != ''
      GROUP BY sc.field_changed
      ORDER BY "totalChanges" DESC
      LIMIT 10;
    `;
    const mostChangedFields = (await this.db.prepare(sqlMostChangedFields).all()) as Array<{
      field: string;
      totalChanges: number;
    }>;

    // Guardado de estado en memoria
    this.cache = {
      coverage: {
        totalTargets: coverage.totalTargets ?? 0,
        totalScans: coverage.totalScans ?? 0,
        totalIps: coverage.totalIps ?? 0,
      },
      securityPosture: {
        targetsWithCriticalPorts: postureRaw.targetsWithCriticalPorts ?? 0,
        criticalPortsPercentage,
        targetsWithInsecureHeaders: postureRaw.targetsWithInsecureHeaders ?? 0,
        insecureHeadersPercentage,
        targetsWithoutKnownIssues: postureRaw.targetsWithoutKnownIssues ?? 0,
      },
      technology: {
        topWebServers,
        topExposedPorts,
      },
      infrastructure: {
        geoDistribution,
      },
      evolution: {
        changesDetected: evolutionTotal.changesDetected ?? 0,
        changeTypes,
        mostChangedFields,
      },
    };
    this.lastFetchTime = now;

    return this.cache;
  }
}
