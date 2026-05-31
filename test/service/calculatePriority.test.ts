import { expect, test, describe } from "bun:test";
import { calculatePriority } from "../../src/core/services/calculatePriority";
import { SENSORS, CDN_PROVIDERS } from "../../src/shared/utils/const";
import type { AnalyzedTarget } from "../../src/core/entities/types";

describe("Stress Test: Orchestrator Priority Logic", () => {

  test("1. El Fantasma: IP 0.0.0.0 debe ser LOW", () => {
    const target = { ip: "0.0.0.0", host: "dead.com", open_ports: [] }as unknown as AnalyzedTarget;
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
    } as  unknown as AnalyzedTarget;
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
});
