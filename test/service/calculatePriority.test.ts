import { expect, test, describe } from "bun:test";
import { calculatePriority } from '../../src/scanner/domain/heuristics/calculatePriority';
import { CDN_PROVIDERS, SENSORS } from '../../src/const';
import type { AnalyzedTarget } from '../../src/types';


describe("Stress Test: Orchestrator Priority Logic", () => {

  test("1. El Fantasma: IP 0.0.0.0 debe ser LOW", () => {
    const target = { ip: "0.0.0.0", host: "dead.com", open_ports: [] } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("2. La Joya de la Corona: DB + Admin + Self-Hosted", () => {
    const target = {
      host: "admin-db.target.com", // Impact: 50(admin) + 30(db) = 80
      ip: "1.1.1.1",
      open_ports: [{ port: 3306 }], // Exposure: 40
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED, // Impact: +20
      cdn: CDN_PROVIDERS.NONE, // Weakness: +15
      webserver: "MySQL/5.7", // Weakness: +25 (version)
    } as unknown as AnalyzedTarget;
    // Score estimado: > 180
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("3. El Falso Positivo: Dev en Cloudflare", () => {
    const target = {
      host: "dev-test.target.com", // Impact: 10
      ip: "1.2.3.4",
      open_ports: [{ port: 80 }, { port: 443 }], // Exposure: 10
      cdn: CDN_PROVIDERS.CLOUDFLARE, // Weakness: -15
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    // Debería ser LOW o MEDIUM. Si da HIGH, tenemos inflación.
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("4. Acceso Remoto Crítico: VPN expuesta", () => {
    const target = {
      host: "vpn.target.com", // Impact: 50
      ip: "2.2.2.2",
      open_ports: [{ port: 443 }, { port: 22 }], // Exposure: 10 + 40 = 50
      cdn: CDN_PROVIDERS.NONE, // Weakness: +15
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("5. El 'Shadow IT': Puerto DevOps (8080) sin CDN", () => {
    const target = {
      host: "marketing-tool.com",
      open_ports: [{ port: 8080 }], // Exposure: 25
      cdn: CDN_PROVIDERS.NONE, // Weakness: +15
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED, // Impact: +20
    } as unknown as AnalyzedTarget;
    // Total: ~60. Debería ser HIGH.
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.HIGH);
  });

  test("6. La Pasarela de Pagos: Keyword pesada pero protegida", () => {
    const target = {
      host: "checkout.target.com", // Impact: 50
      cdn: CDN_PROVIDERS.CLOUDFLARE, // Weakness: -15
      open_ports: [{ port: 443 }], // Exposure: 10
      http_intel: { security: { hsts: true } }, // Weakness: +0
    } as unknown as AnalyzedTarget;
    // El impacto es alto, pero la exposición es baja. Debería ser HIGH o MED.
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.HIGH);
  });

  test("7. Inconsistencia: DNS vivo pero HTTP Unreachable", () => {
    const target = {
      host: "mystery.com",
      ip: "8.8.8.8",
      http_intel: { error: "Unreachable" },
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("8. Exposición masiva (Superficie Inflada)", () => {
    const target = {
      host: "server01.target.com",
      open_ports: Array.from({ length: 12 }, (_, i) => ({ port: 1000 + i })), // +15 por length > 10
    } as unknown as AnalyzedTarget;
    // 15 de exposición + 10 de vida (si estuviera vivo).
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("9. El Gobierno / Entidad Sensible: Keyword Gov", () => {
    const target = {
      host: "portal.gob.ar", // Impact: 50
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED, // Impact: +20
      open_ports: [{ port: 443 }], // Exposure: 10
    } as unknown as AnalyzedTarget;
    // Total 80. Debe ser HIGH.
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.HIGH);
  });

  test("10. Stack Vulnerable: PHP expuesto", () => {
    const target = {
      host: "blog.target.com",
      http_stack: [{ name: "Cookies", version: "PHPSESSID" }], // Impact: +15
      webserver: "Apache/2.2.15", // Weakness: +15 (prod) + 25 (ver) = 40
      cdn: CDN_PROVIDERS.NONE, // Weakness: +10
    } as unknown as AnalyzedTarget;
    // Un simple blog puede ser HIGH si el stack es una basura vieja.
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.HIGH);
  });
  // ==========================================
  // CASOS DE ESTRÉS: SERVIDORES INOCENTES Y REDIRECCIONES
  // ==========================================

  test("11. El Servidor Corporativo Inocente: HTTPS estándar y Cloudflare", () => {
    const target = {
      host: "www.empresa-normal.com",
      ip: "192.0.2.1",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    // Un sitio ultra blindado y corporativo DEBE ser LOW. Si da más, el motor está paranoico.
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("12. La Redirección Limpia (302 Found): Pasarela o CDN saltando", () => {
    const target = {
      host: "auth.empresa-normal.com", // Impact por 'auth' (Tier 1 -> 50 pts)
      ip: "192.0.2.2",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      http_intel: { status: 302, security: { hsts: null, csp: null, nosniff: null, xfo: null } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    // Tiene keyword 'auth' (50) + vida 302 (4) + exposición puerto 443 (10) = 64 puntos totales.
    // ¡Alerta! El motor actual lo mandaría a HIGH solo por llamarse 'auth' aunque esté en Cloudflare y con headers en null.
    // ¿Debería ser HIGH un auth protegido por Cloudflare? Probablemente debería bajar a MEDIUM o LOW.
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("13. El Servidor de Pruebas Caído / Inactivo", () => {
    const target = {
      host: "staging-old.empresa.com",
      ip: "192.0.2.5",
      open_ports: [],
      http_intel: { status: 522 }, // Timeout de Cloudflare / Caído
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });
  test("14. Servidor estático corporativo en Nginx sin versión con headers perfectos", () => {
    const target = {
      host: "static.empresa.com",
      ip: "192.0.2.10",
      open_ports: [{ port: 80 }, { port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "nginx",
      http_intel: {
        status: 200,
        security: { hsts: true, csp: true, nosniff: true, xfo: true },
      },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("15. Landing page de marketing con redirección permanente (301 Moved Permanently)", () => {
    const target = {
      host: "promo.campaign.com",
      ip: "192.0.2.15",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      http_intel: {
        status: 301,
        security: { hsts: true, csp: null, nosniff: null, xfo: null },
      },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("16. API Gateway corporativa con SSL estricto pero detrás de Cloudflare", () => {
    const target = {
      host: "api-gateway.enterprise.org",
      ip: "192.0.2.20",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: {
        status: 200,
        security: { hsts: true, csp: true, nosniff: true, xfo: true },
      },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("17. Servidor de desarrollo interno aislado con puerto de depuración limpio", () => {
    const target = {
      host: "internal-dev-box.local",
      ip: "192.0.2.25",
      open_ports: [{ port: 3000 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Node.js",
      http_intel: { status: 200 },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("18. Documentación estática de producto (GitHub Pages style) con respuesta 200", () => {
    const target = {
      host: "docs.product.io",
      ip: "192.0.2.30",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "GitHub.Com",
      http_intel: {
        status: 200,
        security: { hsts: true, csp: true, nosniff: true, xfo: true },
      },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("19. Servicio de assets públicos (CDN de imágenes) respondientes en 200", () => {
    const target = {
      host: "cdn.media-assets.net",
      ip: "192.0.2.35",
      open_ports: [{ port: 80 }, { port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 200 },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("20. Servidor web corporativo estándar sin keywords de riesgo pero con banner antiguo sin versión", () => {
    const target = {
      host: "corporate-portal.net",
      ip: "192.0.2.40",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache",
      http_intel: {
        status: 200,
        security: { hsts: false, csp: false, nosniff: false, xfo: false },
      },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });
  test("21. Endpoint de telemetría o health check con respuesta 204 No Content", () => {
    const target = {
      host: "health.enterprise.net",
      ip: "192.0.2.45",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 204, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("22. Blog corporativo seguro con cabeceras estrictas tras Cloudflare", () => {
    const target = {
      host: "news.company-blog.com",
      ip: "192.0.2.50",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "nginx",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("23. Página de estado de servicio (Status Page) con respuesta 200 limpia", () => {
    const target = {
      host: "status.system-health.io",
      ip: "192.0.2.55",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("24. Servicio de soporte o ayuda con cabeceras completas y sin versión expuesta", () => {
    const target = {
      host: "helpdesk.support-portal.org",
      ip: "192.0.2.60",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "nginx",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("25. Redirección temporal (307 Temporary Redirect) protegida por infraestructura en la nube", () => {
    const target = {
      host: "redirect.brand-domain.co",
      ip: "192.0.2.65",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 307, security: { hsts: true, csp: null, nosniff: null, xfo: null } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("26. Portal de recursos estáticos con HTTPS estricto y sin banners de versión", () => {
    const target = {
      host: "assets.brand-portal.net",
      ip: "192.0.2.70",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "nginx",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("27. Aplicación web SPA moderna servida desde CDN con headers de seguridad completos", () => {
    const target = {
      host: "app.modern-platform.io",
      ip: "192.0.2.75",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("28. Microservicio interno con respuesta HTTP 200 y puertos mínimos requeridos", () => {
    const target = {
      host: "service.internal-node.local",
      ip: "192.0.2.80",
      open_ports: [{ port: 80 }, { port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "nginx",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("29. Directorio público de sucursales con HTTPS y mitigación completa de CDN", () => {
    const target = {
      host: "locations.global-store.com",
      ip: "192.0.2.85",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("30. Servidor web corporativo con cabeceras completas y sin exposición de puertos de riesgo", () => {
    const target = {
      host: "corporate-main.enterprise-group.org",
      ip: "192.0.2.90",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });
  test("31. CDN seguro pero con puerto de base de datos directamente expuesto en la IP de origen", () => {
    const target = {
      host: "secure-shop.payment-gateway.com",
      ip: "192.0.2.100",
      open_ports: [{ port: 443 }, { port: 3306 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "nginx",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("32. Keyword crítica de administración pero con WAF enterprise activo y headers perfectos", () => {
    const target = {
      host: "admin-portal.secure-enterprise.net",
      ip: "192.0.2.105",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.HIGH);
  });

  test("33. Servidor sin CDN con headers de seguridad perfectos pero usando versión de Apache obsoleta", () => {
    const target = {
      host: "legacy-app.internal-ops.org",
      ip: "192.0.2.110",
      open_ports: [{ port: 80 }, { port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache/2.2.15",
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("34. Redirección 302 expuesta en puerto DevOps alternativo (8080) sin cabeceras de protección", () => {
    const target = {
      host: "redirector.staging-env.io",
      ip: "192.0.2.115",
      open_ports: [{ port: 8080 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Node.js",
      http_intel: { status: 302, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("35. Stack PHP con cookie PHPSESSID pero protegido completamente tras Cloudflare", () => {
    const target = {
      host: "portal.legacy-php-app.com",
      ip: "192.0.2.120",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "nginx",
      http_stack: [{ name: "Cookies", version: "PHPSESSID" }],
      http_intel: { status: 200, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });
  // =====================
  // HIGH
  //=============
  test("36. API de desarrollo con múltiples puertos expuestos (superficie alta) y sin cifrado HSTS", () => {
    const target = {
      host: "api-dev-endpoints.company.net",
      ip: "192.0.2.125",
      open_ports: [{ port: 80 }, { port: 3000 }, { port: 5000 }, { port: 8080 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Express",
      http_intel: { status: 200, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.HIGH);
  });

  test("37. Keyword de autenticación ('auth') con servidor web limpio pero cabeceras de seguridad ausentes", () => {
    const target = {
      host: "auth.corporate-identity.org",
      ip: "192.0.2.130",
      open_ports: [{ port: 80 }, { port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "nginx",
      http_intel: { status: 200, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.HIGH);
  });

  test("38. Servidor de base de datos Redis expuesto (puerto 6379) con hostname genérico corporativo", () => {
    const target = {
      host: "redis-cache-cluster.enterprise.io",
      ip: "192.0.2.135",
      open_ports: [{ port: 6379 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Redis",
      http_intel: { status: 200 },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("39. Portal gubernamental (.gob) con redirección 301 pero usando infraestructura propia sin CDN", () => {
    const target = {
      host: "servicios.ministerio.gob.ar",
      ip: "192.0.2.140",
      open_ports: [{ port: 80 }, { port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache",
      http_intel: { status: 301, security: { hsts: true, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.HIGH);
  });
  //===========
  //CRITICAL
  //========
  test("40. Host con múltiples puertos de acceso remoto (SSH y RDP) activos en IP expuesta directamente", () => {
    const target = {
      host: "bastion-remote-access.corp-net.com",
      ip: "192.0.2.145",
      open_ports: [{ port: 22 }, { port: 3389 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "OpenSSH",
      http_intel: { status: 403 },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });
  test("41. El Trap Clásico: Todos los puertos de base de datos y administración abiertos simultáneamente", () => {
    const target = {
      host: "definitely-not-a-honeypot.evil-corp.net",
      ip: "192.0.2.200",
      open_ports: [
        { port: 21 }, { port: 22 }, { port: 23 }, { port: 3389 },
        { port: 3306 }, { port: 5432 }, { port: 6379 }, { port: 27017 }, { port: 9200 }
      ],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache/1.3.26 (Unix)",
      http_intel: { status: 200, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("42. Superfice Masiva Absurda: Más de 30 puertos arbitrarios abiertos con hostname sospechoso", () => {
    const target = {
      host: "admin-root-db-auth-staging.to.hack.me",
      ip: "192.0.2.205",
      open_ports: Array.from({ length: 35 }, (_, i) => ({ port: 1000 + i })),
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Netcat-Listener/1.0",
      http_intel: { status: 200 },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("43. El Servidor 'Regalo de Reyes': Credenciales en el banner y SMB + RDP + Redis expuestos", () => {
    const target = {
      host: "db-admin-master-node-01.internal-network.net",
      ip: "192.0.2.210",
      open_ports: [{ port: 445 }, { port: 3389 }, { port: 6379 }, { port: 1433 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Microsoft-IIS/5.0",
      http_intel: { status: 200, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("44. Honeypot Obvio: Banner deliberadamente trucho con todas las keywords Tier 1 y puertos críticos", () => {
    const target = {
      host: "payment-gateway-admin-root-login.bypass.org",
      ip: "192.0.2.215",
      open_ports: [{ port: 3306 }, { port: 5432 }, { port: 22 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Cowrie-Honeypot/2.1",
      http_intel: { status: 403 },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("45. El Colador Total: Servicios internos (NetBIOS, SMB, LDAP) apuntando hacia internet abierta", () => {
    const target = {
      host: "domain-controller-exposed.enterprise.local",
      ip: "192.0.2.220",
      open_ports: [{ port: 135 }, { port: 137 }, { port: 138 }, { port: 139 }, { port: 445 }, { port: 389 }, { port: 636 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Samba/3.0.20",
      http_intel: { status: 500 },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("46. Cluster de Bases de Datos NoSQL y SQL sin ningun tipo de header ni seguridad y stack obsoleto", () => {
    const target = {
      host: "mongodb-redis-postgres-dump.public-bucket.io",
      ip: "192.0.2.225",
      open_ports: [{ port: 27017 }, { port: 6379 }, { port: 5432 }, { port: 3306 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "MongoDB/2.4.9",
      http_intel: { status: 200, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("47. El Servidor Fantasma Multi-Keyword con Telnet y FTP activos", () => {
    const target = {
      host: "admin-db-auth-vpn-gateway-root.malicious-domain.com",
      ip: "192.0.2.230",
      open_ports: [{ port: 21 }, { port: 23 }, { port: 3389 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "BusyBox-Telnetd",
      http_intel: { status: 401 },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("48. Contenedor Docker expuesto directamente con API de control remota sin autenticación", () => {
    const target = {
      host: "docker-api-socket-remote.k8s-cluster.net",
      ip: "192.0.2.235",
      open_ports: [{ port: 2375 }, { port: 2376 }, { port: 9000 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Docker/18.09.1",
      http_intel: { status: 200, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("49. Stack PHP arqueológico combinado con phpMyAdmin y puertos de base de datos expuestos", () => {
    const target = {
      host: "phpmyadmin-db-legacy.vulnerable-host.org",
      ip: "192.0.2.240",
      open_ports: [{ port: 3306 }, { port: 8080 }, { port: 80 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache/2.2.3 (CentOS)",
      http_stack: [{ name: "Cookies", version: "PHPSESSID" }],
      http_intel: { status: 200, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("50. El Fin del Mundo: Keywords críticas de todos los tiers, 40 puertos abiertos y sin un solo control defensivo", () => {
    const target = {
      host: "admin-root-db-auth-checkout-payment-gov-api.total-disaster.com",
      ip: "192.0.2.245",
      open_ports: [
        { port: 21 }, { port: 22 }, { port: 25 }, { port: 53 }, { port: 80 },
        { port: 443 }, { port: 445 }, { port: 1433 }, { port: 1521 }, { port: 3306 },
        { port: 3389 }, { port: 5432 }, { port: 6379 }, { port: 8080 }, { port: 27017 }
      ],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache/1.3.37",
      http_intel: { status: 200, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });
  test("51. Servidor expuesto con puerto crítico pero respondiendo 403 Forbidden (mitigación de acceso)", () => {
    const target = {
      host: "admin-panel.target.com",
      ip: "192.0.2.250",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "nginx",
      http_intel: { status: 403, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    // Un 403 bloquea la explotación directa de la aplicación web, por lo que no debería escalar a CRITICAL
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.HIGH);
  });

  test("52. Redirección limpia 301 Permanent Redirect con backend protegido por CDN", () => {
    const target = {
      host: "login.enterprise.com",
      ip: "192.0.2.251",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 301, security: { hsts: true, csp: null, nosniff: null, xfo: null } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("53. Error interno del servidor (500 Internal Server Error) sin CDN y stack obsoleto expuesto", () => {
    const target = {
      host: "broken-app.backend.org",
      ip: "192.0.2.252",
      open_ports: [{ port: 80 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache/2.2.15",
      http_intel: { status: 500, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    // Un 500 indica inestabilidad o caída parcial de la app, el riesgo baja un escalón respecto a un 200 activo
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.HIGH);
  });

  test("54. Timeout de pasarela (Gateway Timeout 522) detrás de Cloudflare", () => {
    const target = {
      host: "gateway.slow-service.net",
      ip: "192.0.2.253",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 522, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("55. Autenticación requerida (401 Unauthorized) en puerto de gestión expuesto", () => {
    const target = {
      host: "management-console.internal.io",
      ip: "192.0.2.254",
      open_ports: [{ port: 8443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Jetty/9.4.0",
      http_intel: { status: 401, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.HIGH);
  });

  test("56. Servicio no disponible (503 Service Unavailable) con balanceador propio", () => {
    const target = {
      host: "maintenance.corporate.com",
      ip: "192.0.2.255",
      open_ports: [{ port: 80 }, { port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "HAProxy",
      http_intel: { status: 503, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("57. Redirección temporal (302 Found) con keyword sensible pero protegida por WAF", () => {
    const target = {
      host: "auth-redirect.secure-bank.org",
      ip: "192.0.2.256",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 302, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("58. Respuesta de contenido parcial (206 Partial Content) en API de streaming sin control de seguridad", () => {
    const target = {
      host: "api-stream.media-server.net",
      ip: "192.0.2.257",
      open_ports: [{ port: 3000 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Node.js/Express",
      http_intel: { status: 206, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("59. Método no permitido (405 Method Not Allowed) en endpoint de API corporativa", () => {
    const target = {
      host: "api.corporate-service.com",
      ip: "192.0.2.258",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "nginx",
      http_intel: { status: 405, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("60. Recurso no encontrado (404 Not Found) en servidor web desnudo sin versión ni exposición crítica", () => {
    const target = {
      host: "orphan-subdomain.target.io",
      ip: "192.0.2.259",
      open_ports: [{ port: 80 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache",
      http_intel: { status: 404, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });
  test("61. Redirección permanente 308 Permanent Redirect con exposición de puertos y sin CDN", () => {
    const target = {
      host: "api-legacy-redirect.company.com",
      ip: "192.0.2.260",
      open_ports: [{ port: 80 }, { port: 443 }, { port: 8080 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache/2.4.49",
      http_intel: { status: 308, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("62. Bloqueo estricto por proxy o firewall de borde (451 Unavailable For Legal Reasons)", () => {
    const target = {
      host: "geo-blocked-service.target.io",
      ip: "192.0.2.261",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 451, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("63. Error de protocolo o mala versión HTTP (505 HTTP Version Not Supported) en servidor autogestionado", () => {
    const target = {
      host: "custom-protocol-daemon.internal.net",
      ip: "192.0.2.262",
      open_ports: [{ port: 80 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "CustomHTTPD/0.1",
      http_intel: { status: 505, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("64. Límite de tasa excedido (429 Too Many Requests) con WAF activo y cabeceras parciales", () => {
    const target = {
      host: "rate-limited-api.enterprise.org",
      ip: "192.0.2.263",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "nginx",
      http_intel: { status: 429, security: { hsts: true, csp: true, nosniff: null, xfo: null } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("65. Payload demasiado grande (413 Content Too Large) en subida de archivos sin CDN", () => {
    const target = {
      host: "upload-service.target.com",
      ip: "192.0.2.264",
      open_ports: [{ port: 80 }, { port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "nginx/1.18.0",
      http_intel: { status: 413, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("66. Precondición fallida (412 Precondition Failed) en microservicio con autenticación estricta", () => {
    const target = {
      host: "conditional-api.service.net",
      ip: "192.0.2.265",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Express",
      http_intel: { status: 412, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("67. Redirección temporal de negocio (303 See Other) detrás de infraestructura cloud", () => {
    const target = {
      host: "checkout-redirect.shop-domain.com",
      ip: "192.0.2.266",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { status: 303, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("68. No modificado (304 Not Modified) en recurso estático con cabeceras incompletas", () => {
    const target = {
      host: "cached-assets.website.io",
      ip: "192.0.2.267",
      open_ports: [{ port: 80 }, { port: 443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache",
      http_intel: { status: 304, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });

  test("69. Autenticación de proxy requerida (407 Proxy Authentication Required) expuesta directamente", () => {
    const target = {
      host: "proxy-gateway.corp-internal.local",
      ip: "192.0.2.268",
      open_ports: [{ port: 3128 }, { port: 8080 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Squid/4.10",
      http_intel: { status: 407, security: { hsts: false, csp: false, nosniff: false, xfo: false } },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeGreaterThanOrEqual(SENSORS.PRIORITY.HIGH);
  });

  test("70. Servidor ocupado con reintento obligatorio (425 Too Early) en pasarela de pagos protegida", () => {
    const target = {
      host: "secure-payment.gateway.org",
      ip: "192.0.2.269",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "nginx",
      http_intel: { status: 425, security: { hsts: true, csp: true, nosniff: true, xfo: true } },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;
    expect(calculatePriority(target)).toBeLessThanOrEqual(SENSORS.PRIORITY.MEDIUM);
  });
  test("71. DB detrás de CDN: Cloudflare no protege un puerto TCP expuesto", () => {
    const target = {
      host: "secure-db.enterprise.com",
      ip: "192.0.2.171",
      open_ports: [{ port: 443 }, { port: 3306 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "nginx",
      http_intel: {
        status: 200,
        security: { hsts: true, csp: true, nosniff: true, xfo: true },
      },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;

    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("72. Admin protegido: CDN + 403 + HTTPS no implica riesgo crítico", () => {
    const target = {
      host: "admin.enterprise.com",
      ip: "192.0.2.172",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: {
        status: 403,
        security: { hsts: true, csp: true, nosniff: true, xfo: true },
      },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;

    expect(calculatePriority(target)).toBeLessThanOrEqual(
      SENSORS.PRIORITY.MEDIUM,
    );
  });

  test("73. Staging vulnerable: nginx antiguo + puerto 8080 sin CDN", () => {
    const target = {
      host: "staging.enterprise.com",
      ip: "192.0.2.173",
      open_ports: [{ port: 80 }, { port: 8080 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "nginx/1.14.2",
      http_intel: {
        status: 200,
        security: { hsts: false, csp: false, nosniff: false, xfo: false },
      },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;

    expect(calculatePriority(target)).toBeGreaterThanOrEqual(
      SENSORS.PRIORITY.HIGH,
    );
  });

  test("74. API pública: HTTPS + headers completos + CDN", () => {
    const target = {
      host: "api.enterprise.com",
      ip: "192.0.2.174",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: {
        status: 200,
        security: { hsts: true, csp: true, nosniff: true, xfo: true },
      },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;

    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("75. API administrativa: api-admin + 401 + puerto 8443 sin CDN", () => {
    const target = {
      host: "api-admin.enterprise.com",
      ip: "192.0.2.175",
      open_ports: [{ port: 8443 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "nginx",
      http_intel: {
        status: 401,
        security: { hsts: false, csp: false, nosniff: false, xfo: false },
      },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;

    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.HIGH);
  });

  test("76. DB sin hostname sospechoso: PostgreSQL expuesto en puerto 5432", () => {
    const target = {
      host: "node-04.enterprise.com",
      ip: "192.0.2.176",
      open_ports: [{ port: 5432 }],
      cdn: CDN_PROVIDERS.NONE,
      webserver: "PostgreSQL",
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;

    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.CRITICAL);
  });

  test("77. Web antigua protegida: Apache antiguo + CDN + headers completos", () => {
    const target = {
      host: "legacy-web.enterprise.com",
      ip: "192.0.2.177",
      open_ports: [{ port: 443 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "Apache/2.2.15",
      http_intel: {
        status: 200,
        security: { hsts: true, csp: true, nosniff: true, xfo: true },
      },
      infra_type: SENSORS.INFRA_TYPE.CLOUD,
    } as unknown as AnalyzedTarget;

    expect(calculatePriority(target)).toBeLessThanOrEqual(
      SENSORS.PRIORITY.MEDIUM,
    );
  });

  test("78. SSH detrás de CDN: puerto 22 expuesto directamente", () => {
    const target = {
      host: "gateway.enterprise.com",
      ip: "192.0.2.178",
      open_ports: [{ port: 443 }, { port: 22 }],
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: {
        status: 200,
        security: { hsts: true, csp: true, nosniff: true, xfo: true },
      },
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;

    expect(calculatePriority(target)).toBeGreaterThanOrEqual(
      SENSORS.PRIORITY.HIGH,
    );
  });

  test("79. DNS únicamente: HTTP unreachable y sin puertos expuestos", () => {
    const target = {
      host: "dns-only.enterprise.com",
      ip: "192.0.2.179",
      open_ports: [],
      cdn: CDN_PROVIDERS.NONE,
      http_intel: {
        error: "Unreachable",
      },
    } as unknown as AnalyzedTarget;

    expect(calculatePriority(target)).toBe(SENSORS.PRIORITY.LOW);
  });

  test("80. Puertos desconocidos: cinco puertos no clasificados no deben elevar a HIGH", () => {
    const target = {
      host: "node-unknown.enterprise.com",
      ip: "192.0.2.180",
      open_ports: [
        { port: 10001 },
        { port: 10002 },
        { port: 10003 },
        { port: 10004 },
        { port: 10005 },
      ],
      cdn: CDN_PROVIDERS.NONE,
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
    } as unknown as AnalyzedTarget;

    expect(calculatePriority(target)).toBeLessThan(
      SENSORS.PRIORITY.HIGH,
    );
  });
});
