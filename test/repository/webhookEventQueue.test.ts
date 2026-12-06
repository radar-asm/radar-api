import { randomUUID } from "node:crypto";
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { PostgresDatabase } from "../../infra/postgres";
import { PostgresScanRepository } from "../../src/scanner/repository";
import type { RadarWebhookRequest } from "../../src/types";

describe("Postgres webhook event queue", () => {
  let db: PostgresDatabase;
  let repository: PostgresScanRepository;
  let eventIds: string[];
  let scanId: number;

  beforeEach(() => {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error("DATABASE_URL es obligatorio para los tests de la cola webhook.");
    }

    db = new PostgresDatabase(connectionString);
    repository = new PostgresScanRepository(db);
    eventIds = [];
    scanId = 1_500_000_000 + Math.floor(Math.random() * 100_000_000);
  });

  afterEach(async () => {
    for (const eventId of eventIds) {
      await db.prepare("DELETE FROM webhook_event_receipts WHERE event_id = $1").run(eventId);
    }
    await db.close();
  });

  function createEvent(
    event: string,
    host?: string,
  ): { eventId: string; body: RadarWebhookRequest } {
    const eventId = randomUUID();
    eventIds.push(eventId);
    const body = {
      event,
      status: event === "scan:finished" ? "completed" : "processing",
      payload: host
        ? { scanId, id: 0, host }
        : {
            scanId,
            status: "completed",
            total_stages_executed: 2,
            total_subdomains_found: 2,
          },
    } as RadarWebhookRequest;

    return { eventId, body };
  }

  async function enqueue(event: string, host?: string): Promise<string> {
    const entry = createEvent(event, host);
    const accepted = await repository.enqueueWebhookEvent({
      eventId: entry.eventId,
      tenantId: 7,
      organizationId: 9,
      scanId,
      body: entry.body,
    });
    expect(accepted).toBe(true);
    return entry.eventId;
  }

  test("deduplicates event IDs using the PostgreSQL primary key", async () => {
    const entry = createEvent("host:discovered", "app.example.test");
    const input = {
      eventId: entry.eventId,
      tenantId: 7,
      organizationId: 9,
      scanId,
      body: entry.body,
    };

    expect(await repository.enqueueWebhookEvent(input)).toBe(true);
    expect(await repository.enqueueWebhookEvent(input)).toBe(false);
  });

  test("preserves same-host order and waits for pending hosts before scan:finished", async () => {
    const discovered = await enqueue("host:discovered", "app.example.test");
    const updated = await enqueue("host:updated", "app.example.test");
    const otherHost = await enqueue("host:discovered", "api.example.test");
    const finished = await enqueue("scan:finished");

    const first = await repository.claimNextWebhookEvent();
    expect(first?.eventId).toBe(discovered);

    const queueSnapshot = await db
      .prepare(
        `SELECT event_id AS "eventId", queue_order AS "queueOrder", status,
                payload::text AS payloadJson,
                payload->'payload'->>'host' AS host
         FROM webhook_event_receipts
         WHERE scan_id = $1
         ORDER BY queue_order`,
      )
      .all(scanId);
    console.info("[WEBHOOK QUEUE TEST SNAPSHOT]", queueSnapshot);

    const second = await repository.claimNextWebhookEvent();
    expect(second?.eventId).toBe(otherHost);

    expect(await repository.claimNextWebhookEvent()).toBeNull();

    await repository.markWebhookEventProcessed(discovered);
    const third = await repository.claimNextWebhookEvent();
    expect(third?.eventId).toBe(updated);

    await repository.markWebhookEventProcessed(updated);
    expect(await repository.claimNextWebhookEvent()).toBeNull();

    await repository.markWebhookEventProcessed(otherHost);
    const terminal = await repository.claimNextWebhookEvent();
    expect(terminal?.eventId).toBe(finished);
    expect(terminal?.body.event).toBe("scan:finished");

    await repository.markWebhookEventProcessed(finished);
    expect(await repository.claimNextWebhookEvent()).toBeNull();
  });
});
