import { describe, test, expect } from "bun:test";
import {extractRootDomain} from "../../helpers/extractDomain"

describe("extractRootDomain() Security & Edge Cases Audit", () => {
  describe("Casos de Éxito: Emails Corporativos y Subdominios Complejos", () => {
    test("Debe extraer el dominio raíz en ccTLDs regionales (LatAm, UK, Asia, etc.)", () => {
      expect(extractRootDomain("juan@ventas.mercadolibre.com.ar")).toBe("mercadolibre.com.ar");
      expect(extractRootDomain("pedro@infra.banco.com.mx")).toBe("banco.com.mx");
      expect(extractRootDomain("dev@sub.empresa.co.uk")).toBe("empresa.co.uk");
      expect(extractRootDomain("support@mail.corporate.com.br")).toBe("corporate.com.br");
      expect(extractRootDomain("user@sub.domain.co.jp")).toBe("domain.co.jp");
    });

    test("Debe extraer el dominio raíz en TLDs globales estándar (.com, .net, .io)", () => {
      expect(extractRootDomain("admin@radar.net")).toBe("radar.net");
      expect(extractRootDomain("mario@corp.sub.target.io")).toBe("target.io");
      expect(extractRootDomain("empleado@company.com")).toBe("company.com");
    });

    test("Debe manejar mayúsculas, espacios y caracteres especiales en la parte local del email", () => {
      expect(extractRootDomain("  USER.NAME+tag@SUB.COMPANY.COM  ")).toBe("company.com");
      expect(extractRootDomain("john.doe_123@subdomain.enterprise.org")).toBe("enterprise.org");
    });
  });

  describe("Casos de Fallo Intentando Romper el Helper (Must Throw 'Bad Email format')", () => {
    test("Debe lanzar error con cadenas vacías, nulas o tipos inválidos", () => {
      expect(() => extractRootDomain("")).toThrow("Bad Email format");
      expect(() => extractRootDomain(null as any)).toThrow("Bad Email format");
      expect(() => extractRootDomain(undefined as any)).toThrow("Bad Email format");
    });

    test("Debe rebotar emails sin '@' o con múltiples '@'", () => {
      expect(() => extractRootDomain("usuario.empresa.com")).toThrow("Bad Email format");
      expect(() => extractRootDomain("juan@@empresa.com")).toThrow("Bad Email format");
      expect(() => extractRootDomain("juan@admin@empresa.com")).toThrow("Bad Email format");
    });

    test("Debe rebotar si falta la parte local o el dominio", () => {
      expect(() => extractRootDomain("@empresa.com")).toThrow("Bad Email format");
      expect(() => extractRootDomain("juan@")).toThrow("Bad Email format");
    });

    test("Debe rebotar dominios sin TLD válido (ej: @localhost, @internal, IPs)", () => {
      expect(() => extractRootDomain("admin@localhost")).toThrow("Bad Email format");
      expect(() => extractRootDomain("user@192.168.1.1")).toThrow("Bad Email format");
      expect(() => extractRootDomain("sysadmin@serverlocal")).toThrow("Bad Email format");
    });

    test("Debe rebotar intentos de injection o caracteres inválidos en el dominio", () => {
      expect(() => extractRootDomain("user@domain..com")).toThrow("Bad Email format");
      expect(() => extractRootDomain("user@<script>alert(1)</script>")).toThrow("Bad Email format");
      expect(() => extractRootDomain("user@domain.com/path")).toThrow("Bad Email format");
    });
  });
});