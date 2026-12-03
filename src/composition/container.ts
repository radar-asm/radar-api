import { emailService } from "../../helpers/emailService";
import { AuthorizationCache } from "../auth/authorizationCache";
import { db } from "../../infra/db";
import { apiEvents, streamService } from "../../infra/events";
import { DemoController } from "../demo/controller";
import { PostgresDemoRepository } from "../demo/repository";
import { DemoSessionService } from "../demo/service";
import { DeltaController } from "../delta/deltaController";
import { PostgresDeltaRepository } from "../delta/deltaRepositorio";
import { DeltaEngineService } from "../delta/deltaService";
import { OrganizationController } from "../organizations/controller";
import { PostgresOrganizationRepository } from "../organizations/repository";
import { OrganizationService } from "../organizations/service";
import { ScanController } from "../scanner/controller";
import { HttpAttemptsService } from "../scanner/domain/services/httpAttemptsService";
import { ScanReportPdfService } from "../scanner/domain/services/scanReportPdfService";
import { PostgresScanRepository } from "../scanner/repository";
import { ScanService } from "../scanner/service";
import { PostgresTenantRepository } from "../tenants/repository";
import { UserController } from "../users/controller";
import { PostgresUserRepository } from "../users/repository";
import { UserService } from "../users/service";

const tenantRepository = new PostgresTenantRepository(db);
const deltaRepository = new PostgresDeltaRepository(db);
const userRepository = new PostgresUserRepository(db);
export const orgRepository = new PostgresOrganizationRepository(db);
export const authorizationCache = new AuthorizationCache((userId, tenantId) =>
  orgRepository.getAuthorizationState(userId, tenantId),
);
export const userService = new UserService(db, tenantRepository, userRepository, orgRepository);
const orgService = new OrganizationService(
  orgRepository,
  userService,
  emailService,
  authorizationCache,
);
export const userController = new UserController(userService);
export const orgController = new OrganizationController(orgService, userService);

const scanRepository = new PostgresScanRepository(db);

const deltaService = new DeltaEngineService(scanRepository, deltaRepository);
export const deltaController = new DeltaController(deltaService);

const httpAttemptsService = new HttpAttemptsService(scanRepository);
const scanReportPdfService = new ScanReportPdfService();
export const scanService = new ScanService(
  scanRepository,
  httpAttemptsService,
  scanReportPdfService,
  orgService,
  deltaService,
  apiEvents,
);
export const scanController = new ScanController(scanService, streamService);

export const demoController = new DemoController(
  new DemoSessionService(new PostgresDemoRepository(db)),
);
