import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { PostgresDatabase } from "../../infra/postgres";
import { PostgresScanRepository } from "../../src/scanner/repository";
import type { RadarWebhookRequest } from "../../src/types";

describe("Postgres webhook event queue", () => {
  let db: PostgresDatabase;
  let repository: PostgresScanRepository;
  let eventIds: string[];
  let scanId: number;

  beforeEach(async () => {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error("DATABASE_URL es obligatorio para los tests de la cola webhook.");
    }

    db = new PostgresDatabase(connectionString);
    repository = new PostgresScanRepository(db);
    eventIds = [];
    scanId = 1_500_000_000 + Math.floor(Math.random() * 100_000_000);

    await db.prepare("DELETE FROM webhook_event_receipts").run();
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
            status: event === "scan:heartbeat" ? "running" : "completed",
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

  test("stores terminal finalization payloads as JSON objects", async () => {
    let tenantId: number | undefined;
    let organizationId: number | undefined;
    let finalizationScanId: number | undefined;

    try {
      const tenant = await db
        .prepare("INSERT INTO tenants (name) VALUES ($1) RETURNING id")
        .get<{ id: number }>(`Webhook finalization test ${crypto.randomUUID()}`);
      if (!tenant) throw new Error("Could not create the finalization test tenant.");
      tenantId = tenant.id;

      const organization = await db
        .prepare("INSERT INTO organizations (name, root_domain) VALUES ($1, $2) RETURNING id")
        .get<{
          id: number;
        }>("Webhook finalization test", `webhook-finalization-${crypto.randomUUID()}.example.test`);
      if (!organization) throw new Error("Could not create the finalization test organization.");
      organizationId = organization.id;

      const scan = await db
        .prepare(
          "INSERT INTO scans (tenant_id, organization_id, target_root) VALUES ($1, $2, $3) RETURNING id",
        )
        .get<{ id: number }>(tenantId, organizationId, "example.test");
      if (!scan) throw new Error("Could not create the finalization test scan.");
      finalizationScanId = scan.id;

      const payload: Record<string, unknown> = {
        event: "scan:finished",
        status: "completed",
        payload: { scanId: finalizationScanId, status: "completed" },
        metadata: { source: "worker" },
      };

      expect(await repository.requestScanFinalization(finalizationScanId, payload)).toBe(true);

      const stored = await db
        .prepare("SELECT finalization_payload AS payload FROM scans WHERE id = $1")
        .get<{ payload: Record<string, unknown> }>(finalizationScanId);

      expect(stored?.payload).toEqual(payload);
    } finally {
      if (finalizationScanId !== undefined) {
        await db.prepare("DELETE FROM scans WHERE id = $1").run(finalizationScanId);
      }
      if (organizationId !== undefined) {
        await db.prepare("DELETE FROM organizations WHERE id = $1").run(organizationId);
      }
      if (tenantId !== undefined) {
        await db.prepare("DELETE FROM tenants WHERE id = $1").run(tenantId);
      }
    }
  });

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

  test("preserves host order, lets heartbeats pass, and gates terminal events", async () => {
    const discovered = await enqueue("host:discovered", "app.example.test");
    const heartbeat = await enqueue("scan:heartbeat");
    const updated = await enqueue("host:updated", "app.example.test");
    const otherHost = await enqueue("host:discovered", "api.example.test");
    const finished = await enqueue("scan:finished");

    const first = await repository.claimNextWebhookEvent();
    expect(first?.eventId).toBe(discovered);

    const second = await repository.claimNextWebhookEvent();
    expect(second?.eventId).toBe(heartbeat);

    const third = await repository.claimNextWebhookEvent();
    expect(third?.eventId).toBe(otherHost);

    expect(await repository.claimNextWebhookEvent()).toBeNull();

    await repository.markWebhookEventProcessed(heartbeat);
    await repository.markWebhookEventProcessed(discovered);

    const fourth = await repository.claimNextWebhookEvent();
    expect(fourth?.eventId).toBe(updated);

    await repository.markWebhookEventProcessed(updated);
    await repository.markWebhookEventProcessed(otherHost);

    const terminal = await repository.claimNextWebhookEvent();
    expect(terminal?.eventId).toBe(finished);
    expect(terminal?.body.event).toBe("scan:finished");

    await repository.markWebhookEventProcessed(finished);
    expect(await repository.claimNextWebhookEvent()).toBeNull();
  });
});
