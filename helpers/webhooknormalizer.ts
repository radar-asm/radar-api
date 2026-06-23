import type { AnalyzedTarget, EventSubdomainAnalisys, OpenPort, Technology } from "../src/types";

export function webhooknormalizer(payload:EventSubdomainAnalisys):AnalyzedTarget {

  return {
        scanId: payload.scanId,
        id: payload.id,
        host: payload.target,
        ip: payload.ip || "0.0.0.0",
        url: payload.http_intel?.protocol
          ? `http://${payload.target}`
          : `https://${payload.target}`,
        status_code: payload.http_intel?.status || 0,
        title: null,
        webserver: payload.webserver || payload.http_intel?.server || null,
        cdn: null,
        priority: 0,
        infra_type: 0,
        action: payload.total_stages_executed,
        asn: null,
        asn_owner: null,
        country: null,
        http_intel: payload.http_intel || {
          protocol: null,
          status: 0,
          security: { hsts: false, csp: false, xfo: false, nosniff: false },
          server: payload.webserver,
          poweredBy: null,
          cookies: false,
          attempts: [],
        },
        http_stack: [] as Technology[],
        open_ports: payload.open_ports || ([] as OpenPort[]),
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
        query: null,
        hosting: false,
        proxy: false,
        reverse: null,
        asname: null,
        as: null,
        org: null,
        regionName: null,
        status: null,
        message: null,
        isProxy: false,
        isCloud: false,
        whois_raw: null,
      };

  
}
