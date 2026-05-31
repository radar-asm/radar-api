import { expect, test, describe } from "bun:test";
import { scoreImpact } from "../../src/core/services/calculateImpact";
import { SENSORS } from "../../src/shared/utils/const";
import type { AnalyzedTarget } from "../../src/core/entities/types";

describe("Stress Test: scoreImpact", () => {

  test("Falla por Indiferencia: 'dev' no debería valer lo mismo que 'bank'", () => {
    const mockDev = { host: "dev.example.com", http_stack: [] } as unknown as AnalyzedTarget;
    const mockBank = { host: "bank.example.com", http_stack: [] } as unknown as AnalyzedTarget;

    const scoreDev = scoreImpact(mockDev);
    const scoreBank = scoreImpact(mockBank);

    expect(scoreBank).toBeGreaterThan(scoreDev);
  });

  test("Falla por Densidad: Más keywords críticas deberían sumar más", () => {
    const simple = { host: "admin.example.com", http_stack: [] } as unknown as AnalyzedTarget;
    const complex = { host: "admin-db-vpn.example.com", http_stack: [] } as unknown as AnalyzedTarget;

    const scoreSimple = scoreImpact(simple);
    const scoreComplex = scoreImpact(complex);

    expect(scoreComplex).toBeGreaterThan(scoreSimple);
  });

  test("Detección de Infra: SELF_HOSTED debe inclinar la balanza", () => {
    const mock = { 
      host: "normal.com", 
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
      http_stack: [], 
    } as unknown as AnalyzedTarget;
    
    const score = scoreImpact(mock);
    expect(score).toBe(20);
  });

  test("Acumulación Cross-Tier: 'admin-db-dev' debe sumar 50 + 30 + 10", () => {
    const mock = { host: "admin-db-dev.example.com", http_stack: [] } as unknown as AnalyzedTarget;
    expect(scoreImpact(mock)).toBe(90);
  });

  test("Repetición de Keywords: 'admin-admin' no debería sumar doble (según tu lógica actual)", () => {
    const mock = { host: "banco-bank.com", http_stack: [] } as unknown as AnalyzedTarget;
    expect(scoreImpact(mock)).toBe(100); 
  });
  test("Combo Letal: Self-Hosted + PHP + Admin keyword", () => {
    const mock = { 
      host: "admin.com", 
      infra_type: SENSORS.INFRA_TYPE.SELF_HOSTED,
      http_stack: [{ name: "PHP", version: "7.4" }], 
    } as unknown as AnalyzedTarget;
    expect(scoreImpact(mock)).toBe(85);
  });

  test("Detección de Cookie Legacy: PHPSESSID debe disparar el bonus de PHP", () => {
    const mock = { 
      host: "app.com", 
      http_stack: [{ name: "Cookies", version: "PHPSESSID" }], 
    } as unknown as AnalyzedTarget;
    expect(scoreImpact(mock)).toBe(15);
  });
  test("Falso Positivo de Subcadena: 'hidden' no debería activar 'id' (Tier 1)", () => {
  // Como tienes 'idp', 'hidden' no debería sumar nada de Tier 1.
    const mock = { host: "hidden.com", http_stack: [] } as unknown as AnalyzedTarget;
    expect(scoreImpact(mock)).toBe(0);
  });

  test("Sensibilidad a Mayúsculas: El host debe ser Case Insensitive", () => {
    const mock = { host: "BANK.example.COM", http_stack: [] } as unknown as AnalyzedTarget;
    expect(scoreImpact(mock)).toBe(50);
  });
  test("Tier 1: Validación de Checkout/Payments", () => {
    const mock = { host: "checkout-pago-tienda.com", http_stack: [] } as unknown as AnalyzedTarget;
    // "checkout" (50) + "pago" (50) = 100
    expect(scoreImpact(mock)).toBe(100);
  });

  test("Tier 2: Validación de CI/CD e Infra de Código", () => {
    const mock = { host: "gitlab-jenkins.internal.com", http_stack: [] } as unknown as AnalyzedTarget;
    // "gitlab" (30) + "jenkins" (30) + "internal" (30) = 90
    expect(scoreImpact(mock)).toBe(90);
  });
  test("Resiliencia: http_stack undefined no debería romper la función", () => {
    const mock = { host: "normal.com", http_stack: undefined } as unknown as AnalyzedTarget;
    expect(() => scoreImpact(mock)).not.toThrow();
    expect(scoreImpact(mock)).toBe(0);
  });

  test("Impacto Mínimo: Un host sin keywords y en Cloud (no self-hosted)", () => {
    const mock = { host: "random-xyz-123.com", infra_type: "CLOUD", http_stack: [] } as unknown as AnalyzedTarget;
    expect(scoreImpact(mock)).toBe(0);
  });
  test("Impacto Extremo: Multiples keywords de Tier 1 y Tier 2", () => {
  // banco (50) + vpn (50) + db (30) + backup (30) + php bonus (15)
    const mock = { 
      host: "banco-vpn-db-backup.com", 
      http_stack: [{ name: "PHP" }], 
    } as unknown as AnalyzedTarget;
  
    expect(scoreImpact(mock)).toBe(175);
  });
  test("Tier 1: Foco en Identidad y SSO", () => {
    const mock = { host: "okta-login-auth.example.com", http_stack: [] } as unknown as AnalyzedTarget;
    // okta (50) + login (50) + auth (50)
    expect(scoreImpact(mock)).toBe(150);
  });
  test("Tier 3: Entornos y Monitoreo", () => {
    const mock = { host: "dev-grafana-staging.com", http_stack: [] } as unknown as AnalyzedTarget;
    // dev (10) + grafana (10) + staging (10)
    expect(scoreImpact(mock)).toBe(30);
  });
  test("Stack: Detección de PHPSESSID sin nombre PHP en el stack", () => {
    const mock = { 
      host: "app.com", 
      http_stack: [{ name: "Cookies", version: "PHPSESSID" }], 
    } as unknown as AnalyzedTarget;
    expect(scoreImpact(mock)).toBe(15);
  });
  test("Falsos Negativos: Keywords similares pero no exactas", () => {
    const mock = { host: "mybank-db-check.com", http_stack: [] } as unknown as AnalyzedTarget;
    // bank (50) + db (30). "check" no es "checkout" ni "payment".
    expect(scoreImpact(mock)).toBe(80);
  });
  test("Tier 2: Foco en Almacenamiento y Secretos", () => {
    const mock = { host: "s3-backup-storage.env.com", http_stack: [] } as unknown as AnalyzedTarget;
    // s3 (30) + backup (30) + storage (30) + env (30)
    expect(scoreImpact(mock)).toBe(120);
  }); 
  test("Combinación: Gestión de DB (phpMyAdmin style)", () => {
    const mock = { host: "phpmyadmin.sql-db.com", http_stack: [] } as unknown as AnalyzedTarget;
    // admin (50) + sql (30) + db (30)
    expect(scoreImpact(mock)).toBe(110);
  });
  test("Tier 1: VPN y Accesos Remotos", () => {
    const mock = { host: "vpn-ssh-gateway.example.com", http_stack: [] }  as unknown as AnalyzedTarget;
    // vpn (50) + ssh (50)
    expect(scoreImpact(mock)).toBe(100);
  }); 
  test("DevOps Stack: Docker y Monitoreo", () => {
    const mock = { host: "docker-grafana.system.com", http_stack: [] } as unknown as AnalyzedTarget;;
    // docker (30) + grafana (10) + system (10)
    expect(scoreImpact(mock)).toBe(50);
  }); 
  test("Baseline: Dominio corporativo sin keywords", () => {
    const mock = { host: "www.empresa-genérica.com", http_stack: [] } as unknown as AnalyzedTarget;;
    expect(scoreImpact(mock)).toBe(0);
  });
});
