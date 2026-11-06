import { expect, test, describe } from "bun:test";
import { CDN_PROVIDERS } from "../../src/const";
import { fingerprintServer, scoreWeakness } from "../../src/scanner/domain/heuristics/calculateWeakness";
import type { AnalyzedTarget } from "../../src/types";

describe("Stress Test: scoreWeakness & Fingerprint", () => {

  test("Falla de Regex: Headers complejos o sin versión", () => {
    const mockCloud = { webserver: "cloudflare", cdn: CDN_PROVIDERS.CLOUDFLARE } as unknown as AnalyzedTarget;
    const mockIIS = { webserver: "Microsoft-IIS/10.0 (Windows)", cdn: 0 } as unknown as AnalyzedTarget;

    const scoreCloud = scoreWeakness(mockCloud);
    const scoreIIS = scoreWeakness(mockIIS);
    expect(scoreCloud).toBeLessThan(10);
    expect(scoreIIS).toBeGreaterThan(10);
  });

  test("Falla de Lógica: El bug del +15 (Sintaxis)", () => {
    const mock = {
      webserver: "Apache/2.4.50",
      http_intel: { security: { hsts: false, csp: false, nosniff: false, xfo: false } },
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);
    expect(score).toBeGreaterThan(30);
  });

  test("Relación CDN vs Seguridad", () => {
    const nakedServer = { cdn: CDN_PROVIDERS.NONE, webserver: "Apache/2.2" } as unknown as AnalyzedTarget;
    const shieldedServer = { cdn: CDN_PROVIDERS.CLOUDFLARE, webserver: "Apache/2.2" } as unknown as AnalyzedTarget;

    const scoreNaked = scoreWeakness(nakedServer);
    const scoreShielded = scoreWeakness(shieldedServer);

    expect(scoreNaked).toBeGreaterThan(scoreShielded);
  });

  test("Capa de Protección vs Mala Higiene: CDN con headers faltantes explícitos", () => {
    const mock = {
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "cloudflare",
      http_intel: { security: { hsts: false, csp: false, nosniff: null, xfo: null } },
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);

    // Lógica: (10 HSTS + 8 CSP + 0 Nosniff/XFO por ser null) - 15 CDN = 3 puntos.
    expect(score).toBe(3);
  });

  test("Vulnerabilidad Expuesta tras CDN: Versión detectada", () => {
    const mock = {
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      webserver: "Apache/2.4.41",
      http_intel: { security: { hsts: true, csp: true, nosniff: true, xfo: true } },
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);

    // Lógica: 25 (Versión) - 15 (CDN) = 10 puntos.
    expect(score).toBe(10);
  });

  test("El Escenario del 'Servidor Desnudo' Máximo", () => {
    const mock = {
      cdn: CDN_PROVIDERS.NONE,
      webserver: "Apache/2.2.15",
      http_intel: { security: { hsts: false, csp: false, nosniff: false, xfo: false } },
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);

    // Lógica: 21 (Headers: 10 + 8 + 3) + 25 (Versión) + 5 (Product) + 10 (No CDN) = 61 puntos.
    expect(score).toBe(61);
  });

  test("Falla por Silencio: Sin headers de servidor ni seguridad evaluada (Nullish)", () => {
    // Escenario: Servidor donde los headers de seguridad son null (no medidos)
    const mock = {
      cdn: CDN_PROVIDERS.NONE,
      webserver: null,
      http_intel: { security: { hsts: null, csp: null, nosniff: null, xfo: null } },
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);

    // 0 (Headers null) + 10 (No CDN) = 10.
    expect(score).toBe(10);
  });

  test("Falla por Ruido: Headers con espacios o formatos raros", () => {
    const mock = {
      webserver: "  Nginx (Ubuntu) ",
      cdn: CDN_PROVIDERS.NONE,
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);
    expect(score).toBeGreaterThan(10);
  });

  test("Robustez: Objeto security malformado o incompleto", () => {
    const mock = {
      webserver: "Apache",
      cdn: CDN_PROVIDERS.NONE,
      http_intel: { security: null },
    } as unknown as AnalyzedTarget;

    expect(() => scoreWeakness(mock)).not.toThrow();
  });

  test("Regex: Captura de versiones complejas", () => {
    const mock = { webserver: "OpenResty/1.19.3.1", cdn: 0 } as unknown as AnalyzedTarget;
    const fp = fingerprintServer(mock.webserver);

    // Debería capturar "1.19.3.1"
    expect(fp.version).toBe("1.19.3.1");
  });

  test("Lógica: Producto detectado sin versión tras CDN", () => {
    const mock = { webserver: "Nginx", cdn: CDN_PROVIDERS.NONE } as unknown as AnalyzedTarget;
    const score = scoreWeakness(mock);

    // 10 (No CDN) + 5 (fp.product && !unknown && !cdn) + 0 (seguridad nullish) = 15
    expect(score).toBe(15);
  });

  test("Piso: Servidor ultra seguro con CDN", () => {
    const mock = {
      webserver: null,
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      http_intel: { security: { hsts: true, csp: true, nosniff: true, xfo: true } },
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);
    // Lógica: 0 (headers) + 0 (versión) - 15 (CDN) = -15 -> Math.max(0) = 0
    expect(score).toBe(0);
  });

  test("Conflicto: Banner de Cloudflare pero CDN detectado como NONE", () => {
    const mock = {
      webserver: "cloudflare",
      cdn: CDN_PROVIDERS.NONE,
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);
    // Debería penalizar DOBLE: 10 por no tener CDN real y 5 por exponer el producto.
    expect(score).toBeGreaterThan(15);
  });

  test("Regex: Case Insensitivity en el banner", () => {
    const mock = { webserver: "APACHE/2.4.1", cdn: 0 } as unknown as AnalyzedTarget;
    const fp = fingerprintServer(mock.webserver);

    expect(fp.product).toBe("apache");
    expect(fp.version).toBe("2.4.1");
  });

  test("Vulnerabilidad tras Escudo: CDN activo + Banner con Versión", () => {
    const mock = {
      webserver: "nginx/1.14.1",
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      http_intel: { security: { hsts: true, csp: true, nosniff: true, xfo: true } },
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);
    // Lógica: 25 (Versión) - 15 (CDN) = 10.
    expect(score).toBe(10);
  });

  test("Higiene Parcial: Solo HSTS explícito sin el resto de la suite", () => {
    const mock = {
      webserver: null,
      cdn: CDN_PROVIDERS.NONE,
      http_intel: { security: { hsts: true, csp: false, nosniff: false, xfo: false } },
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);
    // 0 (HSTS) + 8 (CSP) + 3 (Sniff/XFO) + 10 (No CDN) = 21.
    expect(score).toBe(21);
  });

  test("Invisibilidad: Banner desconocido + CDN", () => {
    const mock = {
      webserver: "MyCustomStack/1.0",
      cdn: CDN_PROVIDERS.CLOUDFLARE,
      http_intel: { security: { hsts: true, csp: true } },
    } as unknown as AnalyzedTarget;

    const score = scoreWeakness(mock);
    // 25 (Version) - 15 (CDN) = 10 + 3 por que no hay match de infra conocida = 13
    expect(score).toBe(13);
  });

  test("Borde: Webserver string vacío", () => {
    const mock = { webserver: "", cdn: CDN_PROVIDERS.NONE } as unknown as AnalyzedTarget;
    const score = scoreWeakness(mock);

    // No debería fallar el Regex y debería tratarlo como "sin info".
    expect(score).toBeGreaterThan(0);
  });

  test("Identificación: Producto sin versión y sin CDN", () => {
    const mock = { webserver: "Apache", cdn: CDN_PROVIDERS.NONE } as unknown as AnalyzedTarget;
    const score = scoreWeakness(mock);

    // 5 (Product) + 10 (No CDN) + 0 (seguridad nullish por defecto) = 15.
    expect(score).toBe(15);
  });
});