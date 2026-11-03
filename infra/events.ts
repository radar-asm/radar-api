import { EventEmitter } from "node:events";
import type { RadarEventPayload } from "../src/types";
import { StreamService } from '../src/scanner/domain/services/streamService';

export const apiEvents = new EventEmitter();
export const streamService = new StreamService();

apiEvents.setMaxListeners(100);


apiEvents.on("radar_event", (data: RadarEventPayload) => {
  const userId = data?.userId as number | undefined;
  const tenantId = data?.tenantId as number | undefined;
  console.log(`[STREAM-TRACE 3] Bus procesando radar_event para UserId: ${userId}`);

  const targetKey = typeof userId === "number" ? userId : tenantId;
  if (!targetKey) {
    console.warn("[SECURITY ALERT] Evento emitido a SSE sin userId ni tenantId. Transmisión abortada.");
    return;
  }

  streamService.sendToUser(targetKey, data);
});
