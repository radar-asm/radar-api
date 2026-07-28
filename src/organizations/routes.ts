import { Router } from "../composition/router";
import { requireOrgRole } from "../../middlewares/orgrole";
import { orgController } from "../composition/container";

export function createOrganizationRouter(): Router {
  const router = new Router();

  router.post("/api/org/validation", async (req) => {
    requireOrgRole(["internal_owner"]);
    return orgController.validateOrg(req);
  });
  return router;
}
