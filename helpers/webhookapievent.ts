import { calculatePriority } from "../src/scanner/services/calculatePriority";
import { calculateStatus, getServerInfo } from "../src/scanner/services/calculateStatus";
import { isServerInfoTrustful } from "../src/scanner/services/isServerInfoTrustful";
import type { AnalyzedTarget, EventSubdomainAnalisys, RadarWebhookRequest } from "../src/types";
import { webhooknormalizer } from "./webhooknormalizer";

export function sendToApiProccessedData(body:RadarWebhookRequest) {
  const payload = body.payload as EventSubdomainAnalisys;
      console.warn("[PAYLOAD Id:]", payload.id);

      const scoringTarget: AnalyzedTarget =  webhooknormalizer(payload)
      const priorityCalculated = calculatePriority(scoringTarget);
      const statusCalculated = calculateStatus(scoringTarget);

      const { serverInfo, techSummary } = getServerInfo(
        scoringTarget,
        scoringTarget.http_intel,
        scoringTarget.http_stack,
      );

      const nmapServerVersion =
        scoringTarget.open_ports.find((p) => p.port === 80 || p.port === 443)?.version || null;
      const isTrustful = isServerInfoTrustful(scoringTarget.webserver, nmapServerVersion);

      const enrichedResponse = {
        ...body,
        payload: {
          ...scoringTarget,
          priority: priorityCalculated,
          app_status: statusCalculated,
          analysis: { serverInfo, techSummary, isServerTrustful: isTrustful },
        },
      };
return { enrichedResponse,priorityCalculated,statusCalculated,isTrustful,payload,scoringTarget}
}
