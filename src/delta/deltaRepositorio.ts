import { Database } from "bun:sqlite";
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

export class SQLiteDeltaRepository {
  private cache: GlobalAnalyticsDTO | null = null;
  private lastFetchTime: number = 0;
  private readonly cacheTTLMs: number = 10 * 60 * 1000; // 10 minutos

  constructor(private db: Database) {}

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
        WHERE s.created_at >= datetime('now', '-30 days')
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
        (SELECT COUNT(*) FROM latest_targets) AS totalTargets,
        (
          SELECT COUNT(*)
          FROM scans
          WHERE created_at >= datetime('now', '-30 days')
        ) AS totalScans,
        (
          SELECT COUNT(DISTINCT ip)
          FROM latest_targets
          WHERE ip IS NOT NULL AND ip != ''
        ) AS totalIps;
    `;
    const coverage = this.db.prepare(sqlCoverage).get() as {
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
        ) AS targetsWithCriticalPorts,

        (
          SELECT COUNT(*)
          FROM latest_targets
          WHERE hsts = 0 OR csp = 0 OR xfo = 0 OR nosniff = 0
        ) AS targetsWithInsecureHeaders,

        (
          SELECT COUNT(*)
          FROM latest_targets t
          WHERE t.hsts = 1 AND t.csp = 1 AND t.xfo = 1 AND t.nosniff = 1
            AND NOT EXISTS (
              SELECT 1 FROM ports p 
              WHERE p.target_id = t.id 
                AND p.port IN (21, 22, 23, 3306, 5432, 6379, 1433, 27017)
            )
        ) AS targetsWithoutKnownIssues;
    `;
    const postureRaw = this.db.prepare(sqlPosture).get() as {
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
        COUNT(DISTINCT p.target_id) AS totalExposed
      FROM ports p
      INNER JOIN latest_targets t ON t.id = p.target_id
      WHERE p.port IN (21, 22, 23, 3306, 5432, 6379, 1433, 27017)
      GROUP BY p.port
      ORDER BY totalExposed DESC
      LIMIT 10;
    `;
    const topExposedPorts = this.db.prepare(sqlPorts).all() as Array<{
      port: number;
      service: string | null;
      totalExposed: number;
    }>;

    // 4. Web Servers
    const sqlWebServers = `
      ${this.LATEST_TARGETS_CTE}
      SELECT
        webserver AS server,
        COUNT(*) AS totalTargets
      FROM latest_targets
      WHERE webserver IS NOT NULL AND webserver != ''
      GROUP BY webserver
      ORDER BY totalTargets DESC
      LIMIT 10;
    `;
    const topWebServers = this.db.prepare(sqlWebServers).all() as Array<{
      server: string;
      totalTargets: number;
    }>;

    // 5. Distribución Geográfica
    const sqlGeo = `
      ${this.LATEST_TARGETS_CTE}
      SELECT
        i.country,
        COUNT(DISTINCT t.host) AS totalTargets,
        COUNT(DISTINCT CASE WHEN i.isProxy = 1 THEN t.host END) AS proxyTargets
      FROM latest_targets t
      INNER JOIN infrastructure i ON i.scan_id = t.scan_id AND i.ip = t.ip
      WHERE i.country IS NOT NULL AND i.country != ''
      GROUP BY i.country
      ORDER BY totalTargets DESC
      LIMIT 15;
    `;
    const geoDistribution = this.db.prepare(sqlGeo).all() as Array<{
      country: string;
      totalTargets: number;
      proxyTargets: number;
    }>;

    // 6. Evolución
    const sqlEvolutionTotal = `
      SELECT COUNT(*) AS changesDetected
      FROM scan_changes
      WHERE created_at >= datetime('now', '-30 days');
    `;
    const evolutionTotal = this.db.prepare(sqlEvolutionTotal).get() as {
      changesDetected: number;
    };

    const sqlChangeTypes = `
      SELECT
        change_type AS typeId,
        COUNT(*) AS totalChanges
      FROM scan_changes
      WHERE created_at >= datetime('now', '-30 days')
      GROUP BY change_type
      ORDER BY totalChanges DESC;
    `;
    const rawChangeTypes = this.db.prepare(sqlChangeTypes).all() as Array<{
      typeId: number;
      totalChanges: number;
    }>;

    // Mapeo de Enums numéricos a strings semánticos
    const changeTypeMap: Record<number, string> = {
      1: "TARGET_ADDED",
      2: "TARGET_MODIFIED",
      3: "TARGET_REMOVED",
    };

    type ChangeTypeItem = {
      typeId: number;
      totalChanges: number;
    };

    const changeTypes = rawChangeTypes.map((item: ChangeTypeItem) => ({
      type: changeTypeMap[item.typeId] ?? `UNKNOWN_TYPE_${item.typeId}`,
      totalChanges: item.totalChanges,
    }));

    // Filtro estricto para remover nulos e ignorar cadenas vacías
    const sqlMostChangedFields = `
      SELECT
        field_changed AS field,
        COUNT(*) AS totalChanges
      FROM scan_changes
      WHERE created_at >= datetime('now', '-30 days')
        AND field_changed IS NOT NULL
        AND field_changed != ''
      GROUP BY field_changed
      ORDER BY totalChanges DESC
      LIMIT 10;
    `;
    const mostChangedFields = this.db.prepare(sqlMostChangedFields).all() as Array<{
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
