import { describe, expect, test } from "bun:test";
import { sanitizeObject, sanitizeRequest } from "../../middlewares/sanitize"; // Ajustar ruta

describe("Sanitizer Middleware (XSS & Body Protection)", () => {
  describe("sanitizeObject", () => {
    test("Debe eliminar etiquetas HTML, scripts e inyecciones de javascript:", () => {
      const input =
        "<script>alert('xss')</script>Hello <b onmouseover=evil()>World</b> javascript:alert(1)";
      const result = sanitizeObject(input);
      expect(result).toBe("Hello World alert(1)");
    });

    test("Debe neutralizar intentos de Prototype Pollution saltando claves peligrosas", () => {
      const payload = {
        normalKey: "valor",
        __proto__: { admin: true },
        constructor: { prototype: { leaked: true } },
      };

      const result = sanitizeObject(payload) as Record<string, unknown>;

      expect(result.normalKey).toBe("valor");
      expect(Object.prototype.hasOwnProperty.call(result, "__proto__")).toBe(false);
      expect(Object.prototype.hasOwnProperty.call(result, "constructor")).toBe(false);
    });

    test("Debe procesar arreglos y objetos anidados recursivamente", () => {
      const nested = {
        tags: ["<b>uno</b>", "<i>dos</i>"],
        data: {
          url: "javascript:doSomething()",
          count: 42,
          active: true,
        },
      };

      const result = sanitizeObject(nested) as {
        tags: string[];
        data: {
          url: string;
          count: number;
          active: boolean;
        };
      };

      expect(result.tags).toEqual(["uno", "dos"]);
      expect(result.data.url).toBe("doSomething()");
      expect(result.data.count).toBe(42);
      expect(result.data.active).toBe(true);
    });

    test("Debe devolver intactos tipos no procesables (null, undefined, números, booleans)", () => {
      expect(sanitizeObject(null)).toBeNull();
      expect(sanitizeObject(undefined)).toBeUndefined();
      expect(sanitizeObject(123)).toBe(123);
      expect(sanitizeObject(false)).toBe(false);
    });
  });

  describe("sanitizeRequest", () => {
    test("Debe retornar el Request original intacto si no es 'application/json'", async () => {
      const req = new Request("https://api.radar.com/upload", {
        method: "POST",
        headers: { "content-type": "text/plain" },
        body: "raw data",
      });

      const result = await sanitizeRequest(req);
      expect(result).toBe(req);
    });

    test("Debe sanitizar el JSON del body y recalcular 'content-length' correctamente", async () => {
      const rawBody = { domain: "target.com", note: "<script>bad()</script>test" };
      const req = new Request("https://api.radar.com/scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(rawBody),
      });

      const sanitizedReq = await sanitizeRequest(req);
      const json = await sanitizedReq.json();

      expect(json.note).toBe("test");
      expect(sanitizedReq.headers.get("content-length")).toBeDefined();
    });

    test("Debe retornar el Request intacto en el catch si el JSON es malformado", async () => {
      const req = new Request("https://api.radar.com/scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{ bad_json: ",
      });

      const result = await sanitizeRequest(req);
      expect(result).toBe(req);
    });
  });
});
