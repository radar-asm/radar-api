import { orchestratorRouter } from "./src/composition/orchestrator";
import "./infra/db"
import { apiEvents, openConnections } from "./infra/events";

const PORT = process.env.PORT || 8080;


const router = orchestratorRouter()



apiEvents.on("radar_event", async (data): Promise<void> => {
  const payload = JSON.stringify(data);
  for (const controller of openConnections) {
    try {
      while (controller.desiredSize !== null && controller.desiredSize <= 0) {
        await Bun.sleep(5);
      }
      controller.enqueue(`data: ${payload}\n\n`);
      await Bun.sleep(10);
    } catch {
      console.error("[EVENTS BRIDGE: CERRANDOSE]")
      openConnections.delete(controller);
    }
  }
});

Bun.serve({
  hostname: "0.0.0.0",
  port: PORT,
  idleTimeout: 255,
  async fetch(req) {
    return await router.resolve(req);
  }
});


console.log(`🚀 API Orquestadora corriendo de forma modular en el puerto http://localhost:${PORT}/api/scan/last`);

