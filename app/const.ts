export const criticalKeywords = {
  // TIER 1: ACTIVOS CRÍTICOS (50 pts) - Dinero, Identidad, Gobierno, Acceso Total
  tier1: [
    "gov", "gob", "policia", "salud", "banco", "bank", "swift", "crypto", "exchange", "trading",
    "vpn", "ssh", "admin", "root", "vault", "auth", "login", "sso", "oauth", "token", 
    "mfa", "2fa", "keycloak", "okta", "adfs", "idp", "checkout", "payment", "pago", 
    "wallet", "billing", "invoice", "pos", "swift",
  ],

  // TIER 2: INFRAESTRUCTURA Y DATOS (30 pts) - Bases de datos, Pipes de CI/CD, Logs
  tier2: [
    "db", "sql", "redis", "s3", "bucket", "storage", "nas", "files", "drive", 
    "dbadmin", "phpadmin", "pgadmin", "mongo-express", "config", "settings", "secret", 
    "env", "docker", "internal", "backup", "archive", "svn", "git", "gitlab", "jenkins", 
    "bitbucket", "sonarqube", "nexus", "traefik", "cpanel", "plesk", "whm",
  ],

  // TIER 3: MONITOREO Y ENTORNOS (10 pts) - Observabilidad y estados de desarrollo
  tier3: [
    "dev", "stg", "test", "staging", "api", "sandbox", "mail", "system", "sistemas", 
    "grafana", "prometheus", "kibana", "elastic", "splunk", "zabbix", "nagios", "uptime", 
    "cloud", "directory", "ldap", "active-directory",
  ],
} as const;

export const STATUS_WEIGHTS: Record<number, number> = {
  401: 15,
  200: 10,
  301: 8, 302: 8, 307: 8, 308: 8,
  403: 5,
};


export const SENSORS={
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
    GENERIC:6,
  },
  PRIORITY: {
    LOW: 0,
    MEDIUM: 1,
    HIGH: 2,
    CRITICAL: 3,
  },
}as const;


export const CDN_PROVIDERS = {
  NONE: 0,
  CLOUDFLARE: 1,
  AKAMAI: 2,
  CLOUDFRONT: 3,
  FASTLY: 4,
  INCAPSULA: 5,
  GOOGLE_CDN:6,
  GITHUB_CDN:7,
  AWS_S3:8,
  UNKNOWN_CDN: 99,
} as const;


