import { Database } from "bun:sqlite";
const db = new Database("/app/data/radar.db");
import { SQLiteScanRepository } from "./scanner/repository";
import { SQLiteTenantRepository } from "./tenants/repository";
import { SQLiteOrganizationRepository } from "./organizations/repository";
import { SQLiteUserRepository } from "./users/repository";
import { DeltaEngineService, ScanService } from "./scanner/service";
import { UserService } from "./users/service";
import { DeltaController, ScanController } from "./scanner/controller";
import { UserController } from "./users/controller";
import { apiEvents, openConnections, router } from "../server";
import { isPremium, planValidation, requireAuth } from "../middlewares/permision";

// ==========================================
// REPOSITORIOS
// ==========================================
const scanRepository = new SQLiteScanRepository(db);
const tenantRepository = new SQLiteTenantRepository(db);
const orgRepository = new SQLiteOrganizationRepository(db);
const userRepository = new SQLiteUserRepository(db);

// ==========================================
// SERVICIOS
// ==========================================

const scanService = new ScanService(scanRepository);
const deltaService = new DeltaEngineService(scanRepository);
const userService = new UserService(db, tenantRepository, userRepository, orgRepository);

// ==========================================
// CONTROLLERS
// ==========================================

const scanController = new ScanController(deltaService, scanService, apiEvents, openConnections);
const deltaController = new DeltaController(deltaService);
const userController = new UserController(userService);

// ==========================================
// delta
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
// scanner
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
// PUBLICAS
// ==========================================
router.post("/api/webhook", async (req) => {
  return scanController.handleWebhook(req);
});
router.post("/api/user/signup", (req) => userController.register(req));
router.post("/api/user/login", (req) => userController.login(req));
