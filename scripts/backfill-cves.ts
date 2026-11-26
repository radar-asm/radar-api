// import { cveServiceIterator } from '../helpers/cveService';
// import { scanRepository } from '../src/composition/container';

// async function runBackfill() {
//   console.log("[BACKFILL] Iniciando barrido de banners históricos para caché de CVEs...");

//   try {
//     // 1. Obtener todos los webservers únicos que ya existen en tus targets históricos
//     // (Asumiendo que agregás un método en tu repo que haga: SELECT DISTINCT webserver FROM targets WHERE webserver IS NOT NULL AND webserver != '')
//     const rawWebservers = await scanRepository.getUniqueWebservers();

//     if (!rawWebservers || rawWebservers.length === 0) {
//       console.log("[BACKFILL] No se encontraron webservers históricos para procesar.");
//       process.exit(0);
//     }

//     console.log(`[BACKFILL] Se encontraron ${rawWebservers.length} banners únicos en la base de datos.`);

//     // 2. Mapear al formato que espera el iterador (FinalizationTarget[])
//     const targetsToProcess = rawWebservers.map(webserver => ({ webserver })) as any[];

//     // 3. Ejecutar el iterador (el cual consultará la DB local/L2, y si no está, irá a la NVD con el delay de 6s)
//     console.log("[BACKFILL] Procesando lote con el iterador inteligente...");
//     const resultsMap = await cveServiceIterator(targetsToProcess);

//     console.log(`[BACKFILL] ¡Proceso completado con éxito! Se procesaron y cachearon ${resultsMap.size} banners únicos.`);
//     process.exit(0);
//   } catch (error) {
//     console.error("[BACKFILL ERROR] Ocurrió un error crítico durante el backfill:", error);
//     process.exit(1);
//   }
// }

// runBackfill();
