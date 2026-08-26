import { describe, test, expect } from "bun:test";
import { normalizeOrgDomain } from "../../helpers/normalizeOrgDomain"; // Ajustá la ruta según tu proyecto
import { isValidUrl } from "../../helpers/isValidUrl";                 // Ajustá la ruta según tu proyecto

describe("URL & Domain Utilities Audit", () => {
  describe("normalizeOrgDomain()", () => {
    test("Debe retornar string vacío si el input es falsy o vacío", () => {
      expect(normalizeOrgDomain("")).toBe("");
      expect(normalizeOrgDomain(null as any)).toBe("");
      expect(normalizeOrgDomain(undefined as any)).toBe("");
    });

    test("Debe extraer el root domain limpiando protocolo, www, puerto y path", () => {
      expect(normalizeOrgDomain("http://www.sub.domain.com.ar:8080/path?query=1")).toBe("domain.com.ar");
      expect(normalizeOrgDomain("https://admin.staging.mercadolibre.com/dashboard")).toBe("mercadolibre.com");
      expect(normalizeOrgDomain("https://www.radar.net/scans")).toBe("radar.net");
    });

    test("Debe procesar dominios ingresados sin protocolo ni barras", () => {
      expect(normalizeOrgDomain("ventas.banco.com.ar")).toBe("banco.com.ar");
      expect(normalizeOrgDomain("subdomain.company.co.uk")).toBe("company.co.uk");
      expect(normalizeOrgDomain("app.sub.domain.io")).toBe("domain.io");
    });

    test("Debe manejar mayúsculas y espacios laterales", () => {
      expect(normalizeOrgDomain("  HTTPS://WWW.TARGET.COM/   ")).toBe("target.com");
    });

    test("Debe retornar hostname fallback si no logra extraer un TLD estándar", () => {
      expect(normalizeOrgDomain("http://localhost:3000")).toBe("localhost");
      expect(normalizeOrgDomain("192.168.1.1")).toBe("192.168.1.1");
    });
  });

  describe("isValidUrl()", () => {
    test("Debe validar URLs y dominios válidos con TLDs reales", () => {
      expect(isValidUrl("https://example.com")).toBe(true);
      expect(isValidUrl("http://sub.domain.co.uk/path")).toBe(true);
      expect(isValidUrl("target.com.ar")).toBe(true);
      expect(isValidUrl("https://api.internal.company.org")).toBe(true);
    });

    test("Debe rebotar entradas vacías o compuestas solo de espacios", () => {
      expect(isValidUrl("")).toBe(false);
      expect(isValidUrl("   ")).toBe(false);
      expect(isValidUrl(null as any)).toBe(false);
    });

    test("Debe rebotar IPs (v4/v6) según la lógica de negocio", () => {
      expect(isValidUrl("192.168.1.1")).toBe(false);
      expect(isValidUrl("http://127.0.0.1:8080")).toBe(false);
      expect(isValidUrl("http://[::1]")).toBe(false);
    });

    test("Debe rebotar 'localhost' explícitamente", () => {
      expect(isValidUrl("localhost")).toBe(false);
      expect(isValidUrl("http://localhost")).toBe(false);
      expect(isValidUrl("http://localhost:3000/api")).toBe(false);
    });

    test("Debe rebotar strings que no contienen puntos o no forman un dominio válido", () => {
      expect(isValidUrl("notadomain")).toBe(false);
      expect(isValidUrl("http://nodomain/")).toBe(false);
    });

    test("Debe rebotar esquemas/payloads de scripts que no resuelven a un dominio válido", () => {
      expect(isValidUrl("javascript:alert(1)")).toBe(false);
      expect(isValidUrl("file:///etc/passwd")).toBe(false);
    });
  });
});