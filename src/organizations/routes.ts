import type { EventEmitter } from "nodemailer/lib/xoauth2";
import { Router } from "../composition/router";
import { createContainer } from "../composition/container";
import { Database } from "bun:sqlite";

export function createOrganizationRouter(
  db: Database,
  apiEvents: EventEmitter,
  openConnections: Set<ReadableStreamDefaultController>,
): Router {
  const router = new Router();
  const { orgController } = createContainer(db, apiEvents, openConnections);

  router.post("/api/org/validation", async (req) => {
    return orgController.validateOrg(req);
  });
  return router;
}
