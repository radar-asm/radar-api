import { orchestratorRouter } from "./src/composition/orchestrator";
import "./infra/db"

const PORT = process.env.PORT || 8080;


const router = orchestratorRouter()


Bun.serve({
  hostname: "0.0.0.0",
  port: PORT,
  idleTimeout: 255,
  async fetch(req) {
    return await router.resolve(req);
  }
});


console.log(`🚀 API Orquestadora corriendo de forma modular en el puerto http://localhost:${PORT}/api/scan/last`);

