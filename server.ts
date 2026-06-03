import { Database } from "bun:sqlite"; 
import { EventEmitter } from "node:events";
import { SQLiteScanRepository } from "./src/scanner/repository";
import { DeltaEngineService, ScanService } from "./src/scanner/service";
import { DeltaController, ScanController } from "./src/scanner/controller";
import { Router } from "./src/scanner/router";

const PORT = process.env.PORT || 8080;
const db = new Database("/app/data/radar.db");
// const db = new Database(":memory");
db.run("PRAGMA journal_mode = WAL;");      // Permite lectura concurrente con escritura
db.run("PRAGMA synchronous = NORMAL;");   // Optimiza la velocidad de escritura en disco
db.run("PRAGMA busy_timeout = 5000;");    // Si la DB está ocupada, Bun esperará hasta 5s an

const apiEvents = new EventEmitter();
const openConnections = new Set<ReadableStreamDefaultController>();

const scanRepository = new SQLiteScanRepository(db);
const scanService = new ScanService(scanRepository);
const deltaService = new DeltaEngineService(scanRepository)
const scanController = new ScanController(deltaService,scanService, apiEvents, openConnections);
const deltaController= new DeltaController(deltaService)

const router = new Router();

router.post("/api/delta/historic",deltaController.getHistoricDelta)
router.post("/api/delta",deltaController.getCustomDelta)
router.post("/api/webhook", scanController.handleWebhook);
router.post("/api/scan", scanController.startScan);
router.get("/api/events", scanController.streamEvents);
router.get("/api/scan/last", scanController.getLastScan);
router.get("/api/scan/host",scanController.getHostDetailById)
router.get("/api/scan", scanController.getScanById)

apiEvents.on("radar_event", async (data) => {
  const payload = JSON.stringify(data);
  for (const controller of openConnections) {
    try {
      while (controller.desiredSize !== null && controller.desiredSize <= 0) {
        await Bun.sleep(5); 
      }
      controller.enqueue(`data: ${payload}\n\n`);
      await Bun.sleep(10);
    } catch {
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

