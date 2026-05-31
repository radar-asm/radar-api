import { expect, test, describe } from "bun:test";
import { classifyTarget } from "../../src/app/phase2Dns/utils/classifyTarget";
import { CDN_PROVIDERS, SENSORS } from "../../src/shared/utils/const";
import { identifyCDN } from "../../src/app/phase2Dns/utils/cdnDetector";
import type { AnalyzedTarget } from "../../src/core/entities/types";

describe("Fase 2: Triage & Classification", () => {
  
  test("Debe marcar como READY y HIGH priority un servidor Self-Hosted", () => {
    const mockTarget = {
      ip: "1.1.1.1",
      asn_owner: "Local ISP Services",
      status_code: 200,
      title: "Welcome",
    } as unknown as AnalyzedTarget;

    const result = classifyTarget(mockTarget);
    
    expect(result.action).toBe(SENSORS.ACTION.READY);
    expect(result.priority).toBe(SENSORS.PRIORITY.HIGH);
    expect(result.infra_type).toBe(SENSORS.INFRA_TYPE.UNKNOWN);
  });

  test("Debe detectar duplicados basado en el fingerprint", () => {
    const mock1 = { ip: "2.2.2.2", status_code: 200, title: "Same", asn_owner: "X" } as unknown as AnalyzedTarget;
    const mock2 = { ip: "2.2.2.2", status_code: 200, title: "Same", asn_owner: "X" } as unknown as AnalyzedTarget;

    classifyTarget(mock1);
    const result2 = classifyTarget(mock2);

    expect(result2.action).toBe(SENSORS.ACTION.DUPLICATE);
  });
});

describe("Fase 2: CDN Detection Logic", () => {
  
  test("No debe caer en el falso positivo de Google Analytics", () => {
    // Simulamos headers que contienen la palabra 'google' pero no son del servidor
    const serverHeader = "Apache/2.4.7";
    const headersRaw = "Set-Cookie: _ga=GA1.2.123; path=/; domain=.nmap.org";
    const asn = { asn_owner: "Linode, LLC" } as unknown as AnalyzedTarget;

    const { cdn } = identifyCDN(asn, serverHeader, headersRaw);

    expect(cdn).not.toBe(CDN_PROVIDERS.GOOGLE_CDN);
    expect(cdn).toBe(CDN_PROVIDERS.NONE);
  });

  test("Debe priorizar firmas de headers sobre el ASN", () => {
    const serverHeader = "cloudflare";
    const asn = { asn_owner: "Amazon.com" } as unknown as AnalyzedTarget; // ASN engañoso

    const { cdn } = identifyCDN(asn, serverHeader, "");

    expect(cdn).toBe(CDN_PROVIDERS.CLOUDFLARE);
  });

  test("Falso Positivo Agresivo: Cookie de Analytics", () => {
    const headersRaw = "set-cookie: __utmz=123.google-analytics.com; path=/";
    const { cdn } = identifyCDN(undefined, "", headersRaw);
    expect(cdn).not.toBe(CDN_PROVIDERS.GOOGLE_CDN);
  });
});

