// src/delta/routes.ts
import { Database } from "bun:sqlite";
import { EventEmitter } from "node:events";
import { createUserRouter } from "./users/routes";
import { createScannerRouter } from "./scanner/routes";
import { Router } from "./scanner/router";
import { createDeltaRouter } from "./delta/routes";

export function orchestratorRouter(
  db: Database,
  apiEvents: EventEmitter,
  openConnections: Set<ReadableStreamDefaultController>,
): Router {
  // 1. Instanciamos el Router principal (el que va a consumir Bun.serve)
  const mainRouter = new Router();

  // 2. Generamos los routers secundarios de cada módulo
  const userRouter = createUserRouter(db, apiEvents, openConnections);
  const scannerRouter = createScannerRouter(db, apiEvents, openConnections);
  const deltaRouter = createDeltaRouter(db, apiEvents, openConnections);

  // 3. FUSIONAMOS: El router principal absorbe todas las rutas
  mainRouter.use(userRouter);
  mainRouter.use(scannerRouter);
  mainRouter.use(deltaRouter);

  // 4. Retornamos el router unificado
  return mainRouter;
}
