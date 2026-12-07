import { describe, expect, test } from "bun:test";
import { classifyScanWebhookEvent } from "../../src/scanner/domain/webhookLifecycle";

describe("scan webhook lifecycle classification", () => {
  test("does not mistake a completed analysis phase for a completed scan", () => {
    expect(classifyScanWebhookEvent("analysis:completed")).toBe("activity");
    expect(classifyScanWebhookEvent("scan:heartbeat")).toBe("heartbeat");
  });

  test("classifies terminal and host events by their explicit event name", () => {
    expect(classifyScanWebhookEvent("scan:finished")).toBe("completed");
    expect(classifyScanWebhookEvent("scan:completed")).toBe("completed");
    expect(classifyScanWebhookEvent("scan:failed")).toBe("failed");
    expect(classifyScanWebhookEvent("host:discovered")).toBe("host");
    expect(classifyScanWebhookEvent("host:updated")).toBe("host");
  });
});
