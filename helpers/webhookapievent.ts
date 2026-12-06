import { calculatePriority } from "../src/scanner/domain/heuristics/calculatePriority";
import { calculateStatus, getServerInfo } from "../src/scanner/domain/heuristics/calculateStatus";
import { isServerInfoTrustful } from "../src/scanner/domain/heuristics/isServerInfoTrustful";
import type { AnalyzedTarget, EventSubdomainAnalisys, RadarWebhookRequest } from "../src/types";
import { webhooknormalizer } from "./webhooknormalizer";

interface EnrichedResponse extends RadarWebhookRequest {
  payload: EventSubdomainAnalisys;
}
export function sendToApiProccessedData(body: RadarWebhookRequest): {
  enrichedResponse: EnrichedResponse;
  priorityCalculated: number;
  statusCalculated: 0 | 1;
  isTrustful: boolean;
  payload: EventSubdomainAnalisys;
  scoringTarget: AnalyzedTarget;
} {
  const payload = body.payload as EventSubdomainAnalisys;
  console.warn("[PAYLOAD Id:]", payload.id);

  const scoringTarget: AnalyzedTarget = webhooknormalizer(payload);
  const priorityCalculated: number = calculatePriority(scoringTarget);
  const statusCalculated: 0 | 1 = calculateStatus(scoringTarget);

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
  return {
    enrichedResponse,
    priorityCalculated,
    statusCalculated,
    isTrustful,
    payload,
    scoringTarget,
  };
}
