import { EventEmitter } from "node:events";
export const apiEvents = new EventEmitter();
export const openConnections = new Set<ReadableStreamDefaultController>();

// Aumentamos el límite para evitar advertencias de Node si hay múltiples instancias de controllers
apiEvents.setMaxListeners(100);


// Suscripción ÚNICA global para retransmitir eventos a las conexiones abiertas
apiEvents.on("radar_event", (data: unknown) => {
  const payload = `data: ${JSON.stringify(data)}\n\n`;

  for (const controller of openConnections) {
    try {
      controller.enqueue(payload);
    } catch {
      // Si falla la transmisión, el socket se cerró y eliminamos únicamente ese controller
      openConnections.delete(controller);
    }
  }
});
