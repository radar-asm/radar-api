import { emailService } from "../../helpers/emailService";
import { db } from "../../infra/db";
import { apiEvents, userConnections } from "../../infra/events";
import { DeltaController } from "../delta/deltaController";
import { DeltaEngineService } from "../delta/deltaService";
import { OrganizationController } from "../organizations/controller";
import { SQLiteOrganizationRepository } from "../organizations/repository";
import { SQLiteDeltaRepository } from "../delta/deltaRepositorio";
import { OrganizationService } from "../organizations/service";
import { ScanController } from "../scanner/controller";
import { SQLiteScanRepository } from "../scanner/repository";
import { ScanService } from "../scanner/service";
import { HttpAttemptsService } from "../scanner/services/httpAttemptsService";
import { ScanReportPdfService } from "../scanner/services/scanReportPdfService";
import { SQLiteTenantRepository } from "../tenants/repository";
import { UserController } from "../users/controller";
import { SQLiteUserRepository } from "../users/repository";
import { UserService } from "../users/service";

const tenantRepository = new SQLiteTenantRepository(db);
const deltaRepository = new SQLiteDeltaRepository(db);
const userRepository = new SQLiteUserRepository(db);
export const orgRepository = new SQLiteOrganizationRepository(db);
export const orgService = new OrganizationService(orgRepository);

export const userService = new UserService(db, tenantRepository, userRepository, orgRepository);
export const userController = new UserController(userService, emailService);
export const orgController = new OrganizationController(orgService, userService);

export const scanRepository = new SQLiteScanRepository(db);

export const deltaService = new DeltaEngineService(scanRepository, deltaRepository);
export const deltaController = new DeltaController(deltaService);

const httpAttemptsService = new HttpAttemptsService(scanRepository);
const scanReportPdfService = new ScanReportPdfService();
export const scanService = new ScanService(
  scanRepository,
  httpAttemptsService,
  scanReportPdfService,
);
export const scanController = new ScanController(
  deltaService,
  scanService,
  apiEvents,
  userConnections,
  orgController,
);
