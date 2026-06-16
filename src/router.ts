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

router.post("/api/delta/historic", deltaController.getHistoricDelta);
router.post("/api/delta", deltaController.getCustomDelta);
router.post("/api/webhook", scanController.handleWebhook);
router.get("/api/events", scanController.streamEvents);

// ==========================================
// scanner
// ==========================================

router.post("/api/scan", scanController.startScan);
router.get("/api/scan/last", scanController.getLastScan);
router.get("/api/scan/host", scanController.getHostDetailById);
router.get("/api/scan", scanController.getScanById);

// ==========================================
// usuarios
// ==========================================

router.post("/api/user/signup", (req) => userController.register(req));
router.post("/api/user/login", (req) => userController.login(req));
