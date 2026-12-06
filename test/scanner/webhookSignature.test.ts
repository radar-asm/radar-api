import { createHmac, randomUUID } from "node:crypto";
import { describe, expect, test } from "bun:test";
import { verifyWebhookSignature } from "../../src/scanner/webhookSignature";

const secret = "test-secret-that-is-at-least-32-characters-long";
const requestTarget = "/api/webhook?tenant_id=1&org_id=2";
const rawBody = JSON.stringify({
  event: "scan:heartbeat",
  status: "processing",
  payload: { scanId: 42 },
});

function createHeaders(timestamp = String(Math.floor(Date.now() / 1000))): {
  timestamp: string;
  eventId: string;
  signature: string;
} {
  const eventId = randomUUID();
  const signature = createHmac("sha256", secret)
    .update(`${timestamp}.${eventId}.${requestTarget}.${rawBody}`)
    .digest("hex");
  return { timestamp, eventId, signature };
}

describe("worker webhook HMAC verification", () => {
  test("accepts a valid signature", () => {
    const headers = createHeaders();
    expect(
      verifyWebhookSignature({
        ...headers,
        requestTarget,
        rawBody,
        secret,
      }),
    ).toEqual({ valid: true, eventId: headers.eventId });
  });

  test("rejects missing credentials and malformed signatures", () => {
    expect(
      verifyWebhookSignature({
        timestamp: null,
        eventId: null,
        signature: null,
        requestTarget,
        rawBody,
        secret,
      }),
    ).toEqual({ valid: false });
  });

  test("rejects stale timestamps", () => {
    const staleTimestamp = String(Math.floor(Date.now() / 1000) - 301);
    const headers = createHeaders(staleTimestamp);
    expect(
      verifyWebhookSignature({
        ...headers,
        requestTarget,
        rawBody,
        secret,
      }),
    ).toEqual({ valid: false });
  });

  test("rejects a modified body or request target", () => {
    const headers = createHeaders();
    expect(
      verifyWebhookSignature({
        ...headers,
        requestTarget,
        rawBody: `${rawBody} `,
        secret,
      }),
    ).toEqual({ valid: false });
    expect(
      verifyWebhookSignature({
        ...headers,
        requestTarget: "/api/webhook?tenant_id=9&org_id=2",
        rawBody,
        secret,
      }),
    ).toEqual({ valid: false });
  });
});
