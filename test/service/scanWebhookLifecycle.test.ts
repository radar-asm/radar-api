import { describe, expect, test } from "bun:test";
import { classifyScanWebhookEvent } from "../../src/scanner/domain/webhookLifecycle";

describe("scan webhook lifecycle event classification", (): void => {
  test("does not treat a completed phase as a completed scan", (): void => {
    expect(classifyScanWebhookEvent("phase-1")).toBe("activity");
  });

  test("recognizes explicit terminal and heartbeat events", (): void => {
    expect(classifyScanWebhookEvent("scan:finished")).toBe("completed");
    expect(classifyScanWebhookEvent("scan:completed")).toBe("completed");
    expect(classifyScanWebhookEvent("scan:failed")).toBe("failed");
    expect(classifyScanWebhookEvent("scan:heartbeat")).toBe("heartbeat");
  });

  test("only host events enter target processing", (): void => {
    expect(classifyScanWebhookEvent("host:discovered")).toBe("host");
    expect(classifyScanWebhookEvent("host:updated")).toBe("host");
    expect(classifyScanWebhookEvent("unknown")).toBe("activity");
  });
});
