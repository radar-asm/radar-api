export interface KeywordDefinition {
  keyword: string;
  tier: 1 | 2 | 3;
  categories: string[];
}
export const KEYWORD_REGISTRY: readonly KeywordDefinition[] = [
  // TIER 1: ACTIVOS CRÍTICOS
  // Dinero, identidad, gobierno y acceso privilegiado.

  { keyword: "gov", tier: 1, categories: ["government"] },
  { keyword: "gob", tier: 1, categories: ["government"] },
  { keyword: "policia", tier: 1, categories: ["government", "law-enforcement"] },
  { keyword: "salud", tier: 1, categories: ["healthcare"] },
  { keyword: "banco", tier: 1, categories: ["financial"] },
  { keyword: "bank", tier: 1, categories: ["financial"] },
  { keyword: "swift", tier: 1, categories: ["financial", "payment"] },
  { keyword: "crypto", tier: 1, categories: ["financial", "payment"] },
  { keyword: "exchange", tier: 1, categories: ["financial", "payment"] },
  { keyword: "trading", tier: 1, categories: ["financial"] },
  { keyword: "vpn", tier: 1, categories: ["remote-access", "network"] },
  { keyword: "ssh", tier: 1, categories: ["remote-access", "administration"] },
  { keyword: "admin", tier: 1, categories: ["administration", "access"] },
  { keyword: "root", tier: 1, categories: ["administration", "privileged-access"] },
  { keyword: "vault", tier: 1, categories: ["secrets", "storage"] },
  { keyword: "auth", tier: 1, categories: ["authentication", "access"] },
  { keyword: "login", tier: 1, categories: ["authentication", "access"] },
  { keyword: "sso", tier: 1, categories: ["authentication", "identity"] },
  { keyword: "oauth", tier: 1, categories: ["authentication", "identity"] },
  { keyword: "token", tier: 1, categories: ["authentication", "secrets"] },
  { keyword: "mfa", tier: 1, categories: ["authentication", "identity"] },
  { keyword: "2fa", tier: 1, categories: ["authentication", "identity"] },
  { keyword: "keycloak", tier: 1, categories: ["authentication", "identity"] },
  { keyword: "okta", tier: 1, categories: ["authentication", "identity"] },
  { keyword: "adfs", tier: 1, categories: ["authentication", "identity"] },
  { keyword: "idp", tier: 1, categories: ["authentication", "identity"] },
  { keyword: "checkout", tier: 1, categories: ["financial", "payment"] },
  { keyword: "payment", tier: 1, categories: ["financial", "payment"] },
  { keyword: "pago", tier: 1, categories: ["financial", "payment"] },
  { keyword: "wallet", tier: 1, categories: ["financial", "payment"] },
  { keyword: "billing", tier: 1, categories: ["financial", "payment"] },
  { keyword: "invoice", tier: 1, categories: ["financial", "payment"] },
  { keyword: "pos", tier: 1, categories: ["financial", "payment"] },

  // TIER 2: INFRAESTRUCTURA Y DATOS
  // Bases de datos, almacenamiento, configuración y DevOps.

  { keyword: "db", tier: 2, categories: ["database", "data"] },
  { keyword: "sql", tier: 2, categories: ["database", "data"] },
  { keyword: "postgres", tier: 2, categories: ["database", "data"] },
  { keyword: "mysql", tier: 2, categories: ["database", "data"] },
  { keyword: "mongodb", tier: 2, categories: ["database", "data"] },
  { keyword: "mongo", tier: 2, categories: ["database", "data"] },
  { keyword: "redis", tier: 2, categories: ["database", "data"] },
  { keyword: "s3", tier: 2, categories: ["storage", "data"] },
  { keyword: "bucket", tier: 2, categories: ["storage", "data"] },
  { keyword: "storage", tier: 2, categories: ["storage", "data"] },
  { keyword: "nas", tier: 2, categories: ["storage", "data"] },
  { keyword: "files", tier: 2, categories: ["storage", "data"] },
  { keyword: "drive", tier: 2, categories: ["storage", "data"] },
  { keyword: "dbadmin", tier: 2, categories: ["database", "administration"] },
  { keyword: "phpadmin", tier: 2, categories: ["database", "administration"] },
  { keyword: "pgadmin", tier: 2, categories: ["database", "administration"] },
  { keyword: "mongo-express", tier: 2, categories: ["database", "administration"] },
  { keyword: "config", tier: 2, categories: ["configuration"] },
  { keyword: "settings", tier: 2, categories: ["configuration"] },
  { keyword: "secret", tier: 2, categories: ["secrets", "configuration"] },
  { keyword: "env", tier: 2, categories: ["configuration", "secrets"] },
  { keyword: "docker", tier: 2, categories: ["devops", "infrastructure"] },
  { keyword: "internal", tier: 2, categories: ["internal-network", "infrastructure"] },
  { keyword: "backup", tier: 2, categories: ["storage", "backup"] },
  { keyword: "archive", tier: 2, categories: ["storage", "backup"] },
  { keyword: "svn", tier: 2, categories: ["source-control", "devops"] },
  { keyword: "git", tier: 2, categories: ["source-control", "devops"] },
  { keyword: "gitlab", tier: 2, categories: ["source-control", "devops"] },
  { keyword: "jenkins", tier: 2, categories: ["ci-cd", "devops"] },
  { keyword: "bitbucket", tier: 2, categories: ["source-control", "devops"] },
  { keyword: "sonarqube", tier: 2, categories: ["code-quality", "devops"] },
  { keyword: "nexus", tier: 2, categories: ["artifact-repository", "devops"] },
  { keyword: "traefik", tier: 2, categories: ["proxy", "infrastructure"] },
  { keyword: "cpanel", tier: 2, categories: ["administration", "hosting"] },
  { keyword: "plesk", tier: 2, categories: ["administration", "hosting"] },
  { keyword: "whm", tier: 2, categories: ["administration", "hosting"] },

  // TIER 3: MONITOREO Y ENTORNOS
  // Aplicaciones, observabilidad y entornos de desarrollo.

  { keyword: "dev", tier: 3, categories: ["environment", "development"] },
  { keyword: "stg", tier: 3, categories: ["environment", "staging"] },
  { keyword: "test", tier: 3, categories: ["environment", "testing"] },
  { keyword: "staging", tier: 3, categories: ["environment", "staging"] },
  { keyword: "api", tier: 3, categories: ["api", "application"] },
  { keyword: "sandbox", tier: 3, categories: ["environment", "testing"] },
  { keyword: "mail", tier: 3, categories: ["email", "communication"] },
  { keyword: "system", tier: 3, categories: ["system", "infrastructure"] },
  { keyword: "sistemas", tier: 3, categories: ["system", "infrastructure"] },
  { keyword: "grafana", tier: 3, categories: ["monitoring", "observability"] },
  { keyword: "prometheus", tier: 3, categories: ["monitoring", "observability"] },
  { keyword: "kibana", tier: 3, categories: ["monitoring", "observability"] },
  { keyword: "elastic", tier: 3, categories: ["monitoring", "observability", "data"] },
  { keyword: "splunk", tier: 3, categories: ["monitoring", "observability"] },
  { keyword: "zabbix", tier: 3, categories: ["monitoring", "observability"] },
  { keyword: "nagios", tier: 3, categories: ["monitoring", "observability"] },
  { keyword: "uptime", tier: 3, categories: ["monitoring", "availability"] },
  { keyword: "cloud", tier: 3, categories: ["cloud", "infrastructure"] },
  { keyword: "directory", tier: 3, categories: ["directory", "identity"] },
  { keyword: "ldap", tier: 3, categories: ["directory", "identity"] },
  { keyword: "active-directory", tier: 3, categories: ["directory", "identity"] },
];

export const criticalKeywords = {
  tier1: KEYWORD_REGISTRY.filter((k): boolean => k.tier === 1).map((k): string => k.keyword),

  tier2: KEYWORD_REGISTRY.filter((k): boolean => k.tier === 2).map((k): string => k.keyword),

  tier3: KEYWORD_REGISTRY.filter((k): boolean => k.tier === 3).map((k): string => k.keyword),
};

export const STATUS_WEIGHTS: Record<number, number> = {
  // Autenticación / Áreas Protegidas (Máximo Interés)
  401: 15,
  403: 5,

  // Éxito / Contenido
  200: 10,
  201: 10,
  202: 8,
  204: 6,

  // Redirecciones
  301: 8,
  302: 8,
  307: 8,
  308: 8,
  303: 6,
  304: 5,

  // Configuración / Errores de Aplicación
  405: 5,
  500: 4,
  400: 3,
  404: 1,
} as const;

export const SENSORS = {
  INFRA_TYPE: {
    UNKNOWN: 0,
    CLOUD: 1,
    SELF_HOSTED: 2,
  },
  ACTION: {
    SCAN_FAILED: 0,
    DUPLICATE: 1,
    SKIP: 2,
    READY: 3,
  },
  INFRA_STATUS: {
    ERROR: 0,
    NOT_AVAILABLE: 1,
    MANAGED: 2,
    VULNERABLE: 3,
    REVIEW_REQUIRED: 4,
    SECURE: 5,
    GENERIC: 6,
  },
  PRIORITY: {
    LOW: 0,
    MEDIUM: 1,
    HIGH: 2,
    CRITICAL: 3,
  },
} as const;

export const CDN_PROVIDERS = {
  NONE: 0,
  CLOUDFLARE: 1,
  AKAMAI: 2,
  CLOUDFRONT: 3,
  FASTLY: 4,
  INCAPSULA: 5,
  GOOGLE_CDN: 6,
  GITHUB_CDN: 7,
  AWS_S3: 8,
  UNKNOWN_CDN: 99,
} as const;
