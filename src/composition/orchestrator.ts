import { Router } from "./router";
import { createUserRouter } from "../users/routes";
import { createScannerRouter } from "../scanner/routes";
import { createDeltaRouter } from "../delta/routes";
import { createOrganizationRouter } from "../organizations/routes";
import { authorizationCache } from "./container";

export function orchestratorRouter(): Router {
  const mainRouter = new Router(authorizationCache);
  const userRouter = createUserRouter();
  const scannerRouter = createScannerRouter();
  const deltaRouter = createDeltaRouter();
  const orgRouter = createOrganizationRouter();

  mainRouter.use(userRouter);
  mainRouter.use(scannerRouter);
  mainRouter.use(deltaRouter);
  mainRouter.use(orgRouter);

  return mainRouter;
}
