import { Database } from "bun:sqlite";
import type { Inteligence } from "../types";

export class SQLiteScanRepository {
  constructor(private db: Database) {}

  async findLastScanByTarget(target: string) {
    return this.db.query(`
      SELECT id as scanId, target_root as targetRoot, created_at as createdAt
      FROM scans 
      WHERE target_root = $target
      ORDER BY created_at DESC LIMIT 1
    `).get({ $target: target }) as { scanId: number; targetRoot: string; createdAt: string } | null;
  }

  async findTargetsMetadataByScanId(scanId: number): Promise<any[]> {
    return this.db.query(`
      SELECT 
        t.scan_id as scanId, t.host as target, t.ip, t.scan_status as status,
        t.priority, t.webserver, t.hsts, t.csp, t.xfo, t.nosniff,
        COALESCE((SELECT json_group_array(json_object('port', p.port, 'protocol', p.protocol, 'transport', p.transport, 'service', p.service, 'version', p.version)) FROM ports p WHERE p.target_id = t.id), '[]') as open_ports_raw,
        COALESCE((SELECT json_group_array(json_object('name', h.name, 'version', h.version)) FROM http_stack h WHERE h.target_id = t.id), '[]') as http_stack_raw
      FROM targets t
      WHERE t.scan_id = $scanId
    `).all({ $scanId: scanId }) as any[];
  }

  async countAssetsInPreviousScan(target: string, currentScanId: number): Promise<number> {
    const previousScan = this.db.query(`
      SELECT id FROM scans WHERE target_root = $target AND id < $currentScanId
      ORDER BY created_at DESC LIMIT 1
    `).get({ $target: target, $currentScanId: currentScanId }) as { id: number } | null;

    if (!previousScan) return 0;

    const countRow = this.db.query(`SELECT COUNT(*) as count FROM targets WHERE scan_id = $prevId`)
      .get({ $prevId: previousScan.id }) as { count: number };
      
    return countRow?.count || 0;
  }

async getExtendedIpInfo(ip:string):Promise<Inteligence> {
  const api= `http://ip-api.com/json/${ip}?fields=status,message,regionName,org,as,asname,reverse,proxy,hosting,query}`;
  const response = await fetch(api, {
    method: "GET",
  });
  if (!response.ok) {
    throw new Error(`Error en la API: ${response.statusText}`);
  }
  const data = (await response.json()) as Inteligence;

  return data;
  }
}
