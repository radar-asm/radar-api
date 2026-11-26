import { describe, expect, test } from "bun:test";
import { parseRadarWebhook } from "../../helpers/webhookcontract";

describe("Radar webhook contract", () => {
  test("acepta eventos parciales con campos adicionales del worker", () => {
    const result = parseRadarWebhook({
      event: "host:updated",
      status: "success",
      payload: {
        scanId: 12,
        analysis_phase: 2,
        analysis_state: "partial",
        evidence: { dns: true, asn: false, http: true, whois: false, nmap: false, whatweb: false },
        extra_worker_data: { raw: true },
      },
    });

    expect(result.payload.scanId).toBe(12);
  });

  test("rechaza eventos sin scanId o con status desconocido", () => {
    expect(() =>
      parseRadarWebhook({ event: "host:updated", status: "invalid", payload: {} }),
    ).toThrow();
  });
});
