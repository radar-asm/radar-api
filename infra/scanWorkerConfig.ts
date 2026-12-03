import { z } from "zod";

const ScanWorkerProviderSchema = z.enum(["ecs", "local"]);

export type ScanWorkerProvider = z.infer<typeof ScanWorkerProviderSchema>;

export function getScanWorkerProvider(): ScanWorkerProvider {
  const result = ScanWorkerProviderSchema.safeParse(process.env.SCAN_WORKER_PROVIDER ?? "ecs");

  if (!result.success) {
    throw new Error(
      'Invalid SCAN_WORKER_PROVIDER. Expected exactly "ecs" or "local".',
    );
  }

  return result.data;
}
