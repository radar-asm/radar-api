import { EventEmitter } from "node:events";

export const apiEvents = new EventEmitter();
export const userConnections = new Map<number, Set<ReadableStreamDefaultController>>();

apiEvents.setMaxListeners(100);

interface RadarEventPayload {
  tenantId?: number;
  userId?: number;
  [key: string]: unknown;
}

// Emite hacia el canal del `userId` si existe, si no cae a `tenantId` por compatibilidad.
apiEvents.on("radar_event", (data: RadarEventPayload) => {
  const userId = data?.userId as number | undefined;
  const tenantId = data?.tenantId as number | undefined;
  console.log(`[STREAM-TRACE 3] Bus procesando radar_event para UserId: ${userId}`);

  const targetKey = typeof userId === "number" ? userId : tenantId;
  if (!targetKey) {
    console.warn("[SECURITY ALERT] Evento emitido a SSE sin userId ni tenantId. Transmisión abortada.");
    return;
  }

  const controllers = userConnections.get(targetKey);
  if (!controllers || controllers.size === 0) return;

  const payload = `data: ${JSON.stringify(data)}\n\n`;

  controllers.forEach((controller) => {
    try {
      controller.enqueue(payload);
    } catch {
      controllers.delete(controller);
      if (controllers.size === 0) {
        userConnections.delete(targetKey);
      }
    }
  });
});