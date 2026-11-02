import type { BypassAttempt } from "../../../types";
import type { PostgresScanRepository } from "../../repository";

export class HttpAttemptsService {
  constructor(private readonly scanRepository: PostgresScanRepository) { }

  async saveForTarget(
    scanId: number | bigint,
    host: string,
    attempts: BypassAttempt[],
  ): Promise<number> {
    return this.scanRepository.saveHttpAttempts(scanId, host, attempts);
  }
}
