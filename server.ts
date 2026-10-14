import { orchestratorRouter } from "./src/composition/orchestrator";
import { db, initializeDatabase } from "./infra/db";

const PORT = process.env.PORT || 8080;

await initializeDatabase();

const router = orchestratorRouter();

Bun.serve({
  hostname: "0.0.0.0",
  port: PORT,
  idleTimeout: 255,
  async fetch(req): Promise<Response> {
    return await router.resolve(req);
  },
});

console.log(`${process.env.PUBLIC_API_URL || `http://localhost:${process.env.PORT || 8080}`}`);

process.on("SIGTERM", (): void => {
  void db.close();
});
process.on("SIGINT", (): void => {
  void db.close();
});
