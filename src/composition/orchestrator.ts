import { Router } from "./router";
import { createUserRouter } from "../users/routes";
import { createScannerRouter } from "../scanner/routes";
import { createDeltaRouter } from "../delta/routes";
import { createOrganizationRouter } from "../organizations/routes";
import { createDemoRouter } from "../demo/routes";
import { authorizationCache, demoController } from "./container";

export function orchestratorRouter(): Router {
  // 1. Instanciamos el Router principal (el que va a consumir Bun.serve)
  const mainRouter = new Router(authorizationCache);

  // 2. Generamos los routers secundarios de cada módulo
  const userRouter = createUserRouter();
  const scannerRouter = createScannerRouter();
  const deltaRouter = createDeltaRouter();
  const orgRouter = createOrganizationRouter();
  const demoRouter = createDemoRouter(demoController);

  // 3. FUSIONAMOS: El router principal absorbe todas las rutas
  mainRouter.use(userRouter);
  mainRouter.use(scannerRouter);
  mainRouter.use(deltaRouter);
  mainRouter.use(orgRouter);
  mainRouter.use(demoRouter);

  // 4. Retornamos el router unificado
  return mainRouter;
}
