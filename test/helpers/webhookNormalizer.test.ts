import { describe, expect, test } from "bun:test";
import { webhooknormalizer } from "../../helpers/webhooknormalizer";
import type { EventSubdomainAnalisys } from "../../src/types";

function createPayload(overrides: Partial<EventSubdomainAnalisys> = {}): EventSubdomainAnalisys {
  return {
    scanId: 1,
    id: 100,
    host: "example.com",
    ip: "1.2.3.4",
    url: "",
    status_code: 0,
    title: null,
    webserver: null,
    cdn: null,
    country: null,
    query: null,
    hosting: null,
    proxy: null,
    reverse: null,
    asname: null,
    as: null,
    org: null,
    regionName: null,
    status: null,
    message: null,
    isProxy: null,
    isCloud: null,
    asn: null,
    asn_owner: null,
    priority: 0,
    infra_type: 0,
    action: 0,
    http_intel: {
      protocol: null,
      status: 200,
      security: { hsts: null, csp: null, xfo: null, nosniff: null },
      server: null,
      poweredBy: null,
      cookies: null,
      attempts: [],
    },
    http_stack: [],
    open_ports: [],
    vulnerabilities: [],
    infra_status: null,
    app_status: 0,
    whois: {
      registrar: null,
      creationDate: null,
      expirationDate: null,
      nameServers: [],
      status: [],
      emails: null,
      raw: "",
    },
    whois_raw: null,
    ...overrides,
  };
}

describe("Webhook Normalizer - Enum Protocol Mapping", () => {
  test("Debe asignar 'http://' únicamente cuando protocol === PROTOCOLS.APP.HTTP (1)", () => {
    const payload = createPayload({
      scanId: 1,
      id: 100,
      host: "insecure.example.com",
      http_intel: {
        protocol: 1,
        status: 200,
        security: { hsts: null, csp: null, xfo: null, nosniff: null },
        server: null,
        poweredBy: null,
        cookies: null,
        attempts: [],
      },
    });

    const res = webhooknormalizer(payload);
    expect(res.url).toBe("http://insecure.example.com");
  });

  test("Debe asignar 'https://' cuando protocol === PROTOCOLS.APP.HTTPS (2)", () => {
    const payload = createPayload({
      scanId: 1,
      id: 101,
      host: "secure.example.com",
      http_intel: {
        protocol: 2,
        status: 200,
        security: { hsts: null, csp: null, xfo: null, nosniff: null },
        server: null,
        poweredBy: null,
        cookies: null,
        attempts: [],
      },
    });

    const res = webhooknormalizer(payload);
    expect(res.url).toBe("https://secure.example.com");
  });

  test("Debe usar fallback 'https://' si la Fase 3 no corrió (protocol = null o 0)", () => {
    const payload = createPayload({
      scanId: 1,
      id: 102,
      host: "pending.example.com",
      http_intel: {
        protocol: null,
        status: 0,
        security: { hsts: null, csp: null, xfo: null, nosniff: null },
        server: null,
        poweredBy: null,
        cookies: null,
        attempts: [],
      },
    });

    const res = webhooknormalizer(payload);
    expect(res.url).toBe("https://pending.example.com");
  });
});
