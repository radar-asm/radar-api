import type { AnalyzedTarget, EventSubdomainAnalisys, OpenPort, Technology } from "../src/types";

/**
 * Convierte el resultado heterogéneo del scanner en el modelo persistente del Radar.
 *
 * @description
 * - QUÉ: Representa la consolidación de identidad, disponibilidad, protocolo e inteligencia técnica de un host.
 * - CÓMO: Prioriza datos explícitos del webhook, aplica defaults seguros y usa HTTPS cuando la fase HTTP no informó protocolo.
 * - PARA QUÉ: Entrega a scoring, delta y dashboard un activo con forma y semántica consistentes.
 */
export function webhooknormalizer(payload: EventSubdomainAnalisys): AnalyzedTarget {
  const httpStatus = payload.http_intel?.status || payload.status_code || 0;

  // HTTPS es el fallback cuando la fase HTTP no informó el protocolo.
  let schema = "https";
  if (payload.http_intel?.protocol === 1) {
    schema = "http";
  }

  // Fallback de Server Banner
  const detectedServer = payload.webserver || payload.http_intel?.server;

  return {
    scanId: payload.scanId,
    id: payload.id,
    host: payload.host,
    ip: payload.ip || "0.0.0.0",
    url: payload.url || `${schema}://${payload.host}`,
    status_code: httpStatus,
    title: payload.title || null,
    webserver: detectedServer || "Desconocido",
    cdn: payload.cdn ?? null,
    analysis_phase: payload.analysis_phase ?? 2,
    analysis_state: payload.analysis_state ?? "partial",
    analysis_confidence: payload.analysis_confidence ?? "low",
    evidence: payload.evidence ?? {
      dns: true,
      asn: Boolean(payload.asn || payload.asn_owner),
      http: Boolean(
        payload.status_code ||
        payload.http_intel?.status ||
        payload.webserver ||
        payload.http_intel?.server
      ),
      whois: Boolean(payload.whois || payload.whois_raw),
      nmap: false,
      whatweb: Boolean(payload.http_stack && payload.http_stack.length > 0),
    },
    priority: payload.priority || 0,
    infra_type: payload.infra_type || 0,
    action: payload?.action || 0,

    // Preservar datos de red BGP / Infraestructura
    asn: payload.asn || null,
    asn_owner: payload.asn_owner || null,
    country: payload.country || null,
    asname: payload.asn_owner || null,

    http_intel: {
      protocol: payload.http_intel?.protocol ?? null,
      status: httpStatus,
      security: payload.http_intel?.security || { hsts: null, csp: null, xfo: null, nosniff: null },
      server: detectedServer || "Desconocido",
      poweredBy: payload.http_intel?.poweredBy || null,
      cookies: payload.http_intel?.cookies || null,
      attempts: payload.http_intel?.attempts || [],
      headers: payload.http_intel?.headers || {},
      error: payload.http_intel?.error || null,
    },

    http_stack: (payload.http_stack as Technology[]) || [],
    open_ports: (payload.open_ports as OpenPort[]) || [],
    vulnerabilities: payload.vulnerabilities || [],
    infra_status: payload.infra_status ?? null,
    app_status: payload.app_status || 0,

    whois: payload.whois || {
      registrar: null,
      creationDate: null,
      expirationDate: null,
      nameServers: [],
      status: [],
      emails: null,
      raw: "",
    },

    query: payload.ip || null,
    hosting: payload.hosting ?? null,
    proxy: payload.proxy ?? null,
    reverse: payload.reverse || null,
    as: payload.asn || null,
    org: payload.asn_owner || null,
    regionName: payload.regionName || null,
    status: payload.status || null,
    message: payload.message || null,
    isProxy: payload.isProxy ?? null,
    isCloud: payload.isCloud ?? null,
    whois_raw: payload.whois_raw || null,
  };
}
