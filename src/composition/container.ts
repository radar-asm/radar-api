import { emailService } from "../../helpers/emailService";
import { db } from "../../infra/db";
import { apiEvents, userConnections } from "../../infra/events";
import { DeltaController } from "../delta/deltaController";
import { DeltaEngineService } from "../delta/deltaService";
import { OrganizationController } from "../organizations/controller";
import { PostgresOrganizationRepository } from "../organizations/repository";
import { PostgresDeltaRepository } from "../delta/deltaRepositorio";
import { OrganizationService } from "../organizations/service";
import { ScanController } from "../scanner/controller";
import { PostgresScanRepository } from '../scanner/repository';
import { ScanService } from "../scanner/service";
import { HttpAttemptsService } from "../scanner/services/httpAttemptsService";
import { ScanReportPdfService } from "../scanner/services/scanReportPdfService";
import { PostgresTenantRepository } from "../tenants/repository";
import { UserController } from "../users/controller";
import { PostgresUserRepository } from "../users/repository";
import { UserService } from "../users/service";

const tenantRepository = new PostgresTenantRepository(db);
const deltaRepository = new PostgresDeltaRepository(db);
const userRepository = new PostgresUserRepository(db);
export const orgRepository = new PostgresOrganizationRepository(db);
export const orgService = new OrganizationService(orgRepository);

export const userService = new UserService(db, tenantRepository, userRepository, orgRepository);
export const userController = new UserController(userService, emailService);
export const orgController = new OrganizationController(orgService, userService);

export const scanRepository = new PostgresScanRepository(db);

export const deltaService = new DeltaEngineService(scanRepository, deltaRepository);
export const deltaController = new DeltaController(deltaService);

const httpAttemptsService = new HttpAttemptsService(scanRepository);
const scanReportPdfService = new ScanReportPdfService();
export const scanService = new ScanService(
  scanRepository,
  httpAttemptsService,
  scanReportPdfService,
  orgService
);
export const scanController = new ScanController(
  deltaService,
  scanService,
  apiEvents,
  userConnections,
  orgController,
);
