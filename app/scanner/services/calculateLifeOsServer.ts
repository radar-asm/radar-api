import { STATUS_WEIGHTS } from "../../const";
import type { AnalyzedTarget } from "../../types";


export function scoreLifeOfServer(item: AnalyzedTarget): number {
  const status = Number(item.http_intel?.status || item.status_code || 0);
  
  if (isNaN(status) || status === 0) return 0;
  if (STATUS_WEIGHTS[status]) return STATUS_WEIGHTS[status];
  if (status >= 400 && status < 600) return 2;
  
  return 0;
}
