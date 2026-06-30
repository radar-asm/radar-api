import { Database } from "bun:sqlite";
import { SQLiteScanRepository } from "./scanner/repository";
import { SQLiteTenantRepository } from "./tenants/repository";
import { SQLiteOrganizationRepository } from "./organizations/repository";
import { SQLiteUserRepository } from "./users/repository";
import { UserService } from "./users/service";
import { ScanController } from "./scanner/controller";
import { UserController } from "./users/controller";
import { isPremium, requireAuth } from "../middlewares/permision";
import { Router } from "./scanner/router";
import { EventEmitter } from "node:events";
import { ScanService } from "./scanner/service";
import { DeltaEngineService } from "./scanner/deltaService";
import { OrganizationService } from "./organizations/service";
import { OrganizationController } from "./organizations/controller";
import { DeltaController } from "./scanner/deltaController";

export function createApplicationRouter(
  db: Database,
  apiEvents: EventEmitter,
  openConnections: Set<ReadableStreamDefaultController>,
): Router {
  const router = new Router();

  // ==========================================
  // INYECCIÓN DE DEPENDENCIAS ÚNICA
  // ==========================================
  const scanRepository = new SQLiteScanRepository(db);
  const tenantRepository = new SQLiteTenantRepository(db);
  const orgRepository = new SQLiteOrganizationRepository(db);
  const userRepository = new SQLiteUserRepository(db);

  // SERVICIOS
  const scanService = new ScanService(scanRepository);
  const deltaService = new DeltaEngineService(scanRepository);
  const userService = new UserService(db, tenantRepository, userRepository, orgRepository);
  const orgService = new OrganizationService(orgRepository);

  // CONTROLLERS
  const orgController = new OrganizationController(orgService);
  const scanController = new ScanController(
    deltaService,
    scanService,
    apiEvents,
    openConnections,
    orgController,
  );
  const deltaController = new DeltaController(deltaService);
  const userController = new UserController(userService);

  // ==========================================
  // 🔒 RUTAS DELTAS (Premium)
  // ==========================================
  router.get("/api/delta/historic", async (req) => {
    const errorResponse = await isPremium(req);
    if (errorResponse) return errorResponse;
    return deltaController.getHistoricDelta(req);
  });

  router.post("/api/delta", async (req) => {
    const errorResponse = await isPremium(req);
    if (errorResponse) return errorResponse;
    return deltaController.getCustomDelta(req);
  });

  router.get("/api/events", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.streamEvents(req);
  });

  // ==========================================
  // 🔒 RUTAS SCANNER (Autenticado)
  // ==========================================
  router.post("/api/scan", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.startScan(req);
  });

  router.get("/api/scan/last", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.getLastScan(req);
  });

  router.get("/api/scan/host", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.getHostDetailById(req);
  });

  router.get("/api/scan", async (req) => {
    const auth = await requireAuth(req);
    if (auth.errorResponse) return auth.errorResponse;
    return scanController.getScanById(req);
  });

  // ==========================================
  // 🔓 RUTAS PÚBLICAS
  // ==========================================
  router.post("/api/webhook", async (req) => {
    return scanController.handleWebhook(req);
  });
  router.post("/api/user/signup", (req) => userController.register(req));
  router.post("/api/user/login", (req) => userController.login(req));

  return router;
}
