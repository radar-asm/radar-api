import { createHmac, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import postgres from "postgres";

type ReplayFixture = {
  tenantId: number;
  organizationId: number;
  scanId: number;
  expectedTargetsAtLeast: number;
  events: Array<{ body: Record<string, unknown> }>;
};

const fixturePath = Bun.argv[2];
const apiBaseUrl = process.env.RADAR_REPLAY_API_URL;
const secret = process.env.RADAR_REPLAY_WEBHOOK_SECRET;
const databaseUrl = process.env.DATABASE_URL;

if (!fixturePath || !apiBaseUrl || !secret || secret.length < 32 || !databaseUrl) {
  throw new Error(
    "Usage: bun run test:webhook-replay <fixture.json> with RADAR_REPLAY_API_URL, RADAR_REPLAY_WEBHOOK_SECRET (32+ chars), and DATABASE_URL set.",
  );
}

const fixture = JSON.parse(await readFile(fixturePath, "utf8")) as ReplayFixture;
if (
  !Number.isSafeInteger(fixture.scanId) ||
  !Number.isSafeInteger(fixture.tenantId) ||
  !Number.isSafeInteger(fixture.organizationId) ||
  !Array.isArray(fixture.events) ||
  fixture.events.length === 0
) {
  throw new Error("Fixture must include scanId, tenantId, organizationId and a non-empty events array.");
}

const endpoint = new URL("/api/webhook", apiBaseUrl);
endpoint.searchParams.set("tenant_id", String(fixture.tenantId));
endpoint.searchParams.set("org_id", String(fixture.organizationId));
const requestTarget = endpoint.pathname + endpoint.search;
const sql = postgres(databaseUrl, { max: 1 });
const startedAt = Date.now();

try {
  for (const [index, event] of fixture.events.entries()) {
    if (!event.body || typeof event.body !== "object" || Array.isArray(event.body)) {
      throw new Error(`Fixture event ${index + 1} has no JSON object body.`);
    }

    const bodyScanId = (event.body.payload as Record<string, unknown> | undefined)?.scanId;
    if (Number(bodyScanId) !== fixture.scanId) {
      throw new Error(`Fixture event ${index + 1} references scan ${String(bodyScanId)}, expected ${fixture.scanId}.`);
    }

    const rawBody = JSON.stringify(event.body);
    const timestamp = String(Math.floor(Date.now() / 1000));
    const eventId = randomUUID();
    const signature = createHmac("sha256", secret)
      .update(`${timestamp}.${eventId}.${requestTarget}.${rawBody}`)
      .digest("hex");

    const requestStartedAt = Date.now();
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Radar-Timestamp": timestamp,
        "X-Radar-Event-Id": eventId,
        "X-Radar-Signature": signature,
      },
      body: rawBody,
    });
    const elapsedMs = Date.now() - requestStartedAt;
    const responseText = await response.text();

    console.info(
      JSON.stringify({
        sequence: index + 1,
        event: event.body.event,
        eventId,
        status: response.status,
        elapsedMs,
        response: responseText.slice(0, 300),
      }),
    );

    if (!response.ok) {
      throw new Error(`Webhook event ${index + 1} returned HTTP ${response.status}.`);
    }
  }

  const deadline = Date.now() + 120_000;
  let state:
    | { status: string; totalTargets: number; priorityTargets: number }
    | undefined;

  while (Date.now() < deadline) {
    const rows = await sql`
      SELECT
        s.status,
        COUNT(t.id)::int AS "totalTargets",
        COUNT(t.id) FILTER (WHERE t.priority >= 2)::int AS "priorityTargets"
      FROM scans s
      LEFT JOIN targets t ON t.scan_id = s.id
      WHERE s.id = ${fixture.scanId}
      GROUP BY s.id
    `;
    state = rows[0];

    if (
      state?.status === "completed" &&
      state.totalTargets >= fixture.expectedTargetsAtLeast
    ) {
      break;
    }
    await Bun.sleep(1_000);
  }

  if (
    !state ||
    state.status !== "completed" ||
    state.totalTargets < fixture.expectedTargetsAtLeast
  ) {
    throw new Error(
      `Replay did not reach expected final state within 120s. DB state: ${JSON.stringify(state)}`,
    );
  }

  console.info(
    JSON.stringify({
      result: "PASS",
      scanId: fixture.scanId,
      status: state.status,
      totalTargets: state.totalTargets,
      priorityTargets: state.priorityTargets,
      globalRiskScore: state.priorityTargets > 0 ? "HIGH" : "SAFE",
      eventCount: fixture.events.length,
      totalElapsedMs: Date.now() - startedAt,
    }),
  );
} finally {
  await sql.end();
}
