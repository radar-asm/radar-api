import { DeltaController } from "../delta/deltaController";
import { DeltaEngineService } from "../delta/deltaService";
import { OrganizationController } from "../organizations/controller";
import { SQLiteOrganizationRepository } from "../organizations/repository";
import { OrganizationService } from "../organizations/service";
import { ScanController } from "../scanner/controller";
import { SQLiteScanRepository } from "../scanner/repository";
import { ScanService } from "../scanner/service";
import { SQLiteTenantRepository } from "../tenants/repository";
import { UserController } from "../users/controller";
import { SQLiteUserRepository } from "../users/repository";
import { UserService } from "../users/service";
import { EventEmitter } from "node:events";
import { Database } from "bun:sqlite";
import { EmailService } from "../../helpers/emailService";

export function createContainer(
  db: Database,
  apiEvents: EventEmitter,
  openConnections: Set<ReadableStreamDefaultController>,
) {
  // ==========================================
  // INYECCIÓN DE DEPENDENCIAS ÚNICA
  // ==========================================
  const scanRepository = new SQLiteScanRepository(db);
  const orgRepository = new SQLiteOrganizationRepository(db);
  const tenantRepository = new SQLiteTenantRepository(db);
  const userRepository = new SQLiteUserRepository(db);

  // SERVICIOS
  const scanService = new ScanService(scanRepository);
  const deltaService = new DeltaEngineService(scanRepository);
  const orgService = new OrganizationService(orgRepository);
  const userService = new UserService(db, tenantRepository, userRepository, orgRepository);

  const emailService = new EmailService();
  // CONTROLLERS
  const orgController = new OrganizationController(orgService);
  const scanController = new ScanController(
    deltaService,
    scanService,
    apiEvents,
    openConnections,
    orgController,
  );

  const userController = new UserController(userService, emailService);
  const deltaController = new DeltaController(deltaService);

  return {
    scanService,
    scanController,
    scanRepository,
    deltaService,
    deltaController,
    orgController,
    orgService,
    orgRepository,
    tenantRepository,
    userService,
    userController,
    userRepository,
  };
}
