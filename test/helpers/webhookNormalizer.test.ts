import { describe, test, expect } from "bun:test";
import { webhooknormalizer } from "../../helpers/webhooknormalizer"; 


describe("Webhook Normalizer - Enum Protocol Mapping", () => {
  test("Debe asignar 'http://' únicamente cuando protocol === PROTOCOLS.APP.HTTP (1)", () => {
    const payload: any = {
      scanId: 1,
      id: 100,
      host: "insecure.example.com",
      http_intel: { protocol: 1, status: 200 }
    };

    const res = webhooknormalizer(payload);
    expect(res.url).toBe("http://insecure.example.com");
  });

  test("Debe asignar 'https://' cuando protocol === PROTOCOLS.APP.HTTPS (2)", () => {
    const payload: any = {
      scanId: 1,
      id: 101,
      host: "secure.example.com",
      http_intel: { protocol: 2, status: 200 }
    };

    const res = webhooknormalizer(payload);
    expect(res.url).toBe("https://secure.example.com");
  });

  test("Debe usar fallback 'https://' si la Fase 3 no corrió (protocol = null o 0)", () => {
    const payload: any = {
      scanId: 1,
      id: 102,
      host: "pending.example.com",
      http_intel: null
    };

    const res = webhooknormalizer(payload);
    expect(res.url).toBe("https://pending.example.com");
  });
});