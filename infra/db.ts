import { Database } from "bun:sqlite"; 
import { DatabaseMigrator } from "./migration";




export const db = new Database("/app/data/radar.db");
// const db = new Database(":memory");
db.run("PRAGMA journal_mode = WAL;");      // Permite lectura concurrente con escritura
db.run("PRAGMA synchronous = NORMAL;");   // Optimiza la velocidad de escritura en disco
db.run("PRAGMA busy_timeout = 5000;");    // Si la DB está ocupada, Bun esperará hasta 5s an
const migrator = new DatabaseMigrator(db);
db.run("PRAGMA foreign_keys = ON;");       // ◄ AGREGÁ ESTA LÍNEA OBLIGATORIAMENTE
migrator.runAll();



