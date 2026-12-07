# Local worker webhook replay

This replay runs against the real API webhook route and a real PostgreSQL test database. It does not start the worker, execute reconnaissance tools, or call Fargate.

## Prerequisites

- API running locally and connected to the dedicated test database.
- A test scan row created for the fixture's `scanId`, `tenantId`, and `organizationId`.
- `RADAR_WEBHOOK_SECRET` configured on the API with the same test-only value supplied to the replay command.
- Captured worker events from a failing OSINT scan, stored in the fixture below.
- A clean/recreated test scan before every replay. Do not replay into a production database.

## Fixture format

Create a local JSON file (do not commit real customer data) with this shape:

```json
{
  "tenantId": 1,
  "organizationId": 1,
  "scanId": 12345,
  "expectedTargetsAtLeast": 1,
  "events": [
    {
      "body": {
        "event": "host:discovered",
        "status": "processing",
        "payload": {
          "scanId": 12345
        }
      }
    },
    {
      "body": {
        "event": "scan:finished",
        "status": "completed",
        "payload": {
          "scanId": 12345
        }
      }
    }
  ]
}
```

The example above is only a structural template, not a captured worker payload. Replace it with the complete event bodies from the real failing execution, preserving order and fields. Keep every event's `payload.scanId` consistent with the fixture. Remove secrets and replace customer-specific values without changing field types or event ordering.

## Run

```bash
export RADAR_REPLAY_API_URL=http://localhost:8080
export RADAR_REPLAY_WEBHOOK_SECRET='a-test-secret-with-at-least-32-characters'
export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5433/radar_test'
bun run test:webhook-replay ./path/to/failing-scan.fixture.json
```

The runner signs each request with a fresh event ID and timestamp, submits events sequentially to `POST /api/webhook`, and logs event type, response code, latency and event ID. It then polls PostgreSQL for up to two minutes and asserts that the scan is completed and the expected minimum number of targets is persisted. The final output includes the priority-derived risk value for comparison with the API/SSE summary.

A failed event stops the replay immediately. The error includes its sequence and response; earlier events remain persisted, so reset the test scan before rerunning.
