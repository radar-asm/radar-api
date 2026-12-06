import { createHmac, randomUUID } from "node:crypto";
import { describe, expect, test } from "bun:test";
import { ScanController } from "../../src/scanner/controller";
import type { ScanService } from "../../src/scanner/service";

const secret = "test-webhook-secret-with-at-least-32-characters";

function createWebhookRequest(overrides: { signature?: string } = {}): {
  request: Request;
  eventId: string;
  body: Record<string, unknown>;
} {
  const url = "http://api.test/api/webhook?tenant_id=7&org_id=9";
  const requestUrl = new URL(url);
  const requestTarget = `${requestUrl.pathname}${requestUrl.search}`;
  const timestamp = String(Math.floor(Date.now() / 1000));
  const eventId = randomUUID();
  const body = {
    event: "host:discovered",
    status: "processing",
    payload: { scanId: 13, host: "app.example.test" },
  };
  const rawBody = JSON.stringify(body);
  const signature =
    overrides.signature ??
    createHmac("sha256", secret)
      .update(`${timestamp}.${eventId}.${requestTarget}.${rawBody}`)
      .digest("hex");

  return {
    eventId,
    body,
    request: new Request(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Radar-Timestamp": timestamp,
        "X-Radar-Event-Id": eventId,
        "X-Radar-Signature": signature,
      },
      body: rawBody,
    }),
  };
}

function createController(
  service: Pick<ScanService, "enqueueWebhookEvent" | "processPendingWebhookEvents">,
): ScanController {
  return new ScanController(
    service as unknown as ScanService,
    {} as ConstructorParameters<typeof ScanController>[1],
  );
}

describe("webhook durable ACK", () => {
  test("persists a verified event and acknowledges without awaiting its processing", async () => {
    process.env.RADAR_WEBHOOK_SECRET = secret;
    let queuedInput: unknown;
    let processingStarted = false;
    const service = {
      enqueueWebhookEvent: (input: unknown) => {
        queuedInput = input;
        return Promise.resolve(true);
      },
      processPendingWebhookEvents: () => {
        processingStarted = true;
        return new Promise<void>(() => undefined);
      },
    };

    const { request, eventId } = createWebhookRequest();
    const response = await createController(service).handleWebhook(request);

    expect(response.status).toBe(202);
    expect(queuedInput).toEqual({
      eventId,
      tenantId: 7,
      organizationId: 9,
      scanId: 13,
      body: {
        event: "host:discovered",
        status: "processing",
        payload: { scanId: 13, host: "app.example.test" },
      },
    });
    expect(processingStarted).toBe(true);
  });

  test("acknowledges duplicate event IDs without enqueuing them again", async () => {
    process.env.RADAR_WEBHOOK_SECRET = secret;
    let processingStarted = false;
    const service = {
      enqueueWebhookEvent: () => Promise.resolve(false),
      processPendingWebhookEvents: () => {
        processingStarted = true;
        return Promise.resolve();
      },
    };

    const { request } = createWebhookRequest();
    const response = await createController(service).handleWebhook(request);

    expect(response.status).toBe(200);
    expect(processingStarted).toBe(true);
  });

  test("rejects an invalid signature before writing to the queue", async () => {
    process.env.RADAR_WEBHOOK_SECRET = secret;
    let enqueueCalled = false;
    const service = {
      enqueueWebhookEvent: () => {
        enqueueCalled = true;
        return Promise.resolve(true);
      },
      processPendingWebhookEvents: () => Promise.resolve(),
    };

    const { request } = createWebhookRequest({ signature: "0".repeat(64) });
    const response = await createController(service).handleWebhook(request);

    expect(response.status).toBe(401);
    expect(enqueueCalled).toBe(false);
  });
});
