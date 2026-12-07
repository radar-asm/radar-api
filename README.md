# Radar API

[![Architecture diagram](https://gitdiagram.com/diagram-badge.svg)](https://gitdiagram.com/radar-asm/radar-api?utm_source=readme&utm_medium=badge)

Radar API is the backend service of **Radar**, an external attack-surface monitoring platform. It coordinates scan requests, receives findings from the scanning worker, persists the organization's observed assets, and serves the results and security context consumed by the Radar dashboard.

The API is the system's control and data boundary: it manages accounts and organization access, scan lifecycle and history, asset intelligence, risk prioritization, vulnerability inventory, and report delivery. It supports local development and deployments where scan execution is delegated to a local Docker worker or an AWS ECS/Fargate task.

[![Architecture diagram of radar-asm/radar-api](https://gitdiagram.com/radar-asm/radar-api/diagram.png)](https://gitdiagram.com/radar-asm/radar-api?utm_source=readme&utm_medium=picture)

## Run locally

### Requirements

- [Bun](https://bun.sh/) (runtime and package manager)
- PostgreSQL reachable from the API
- Docker Engine and Docker Compose, when using the local scan worker
- The Radar worker image and a Docker network shared by API and worker, for local scans

### Install and configure

```bash
git clone https://github.com/radar-asm/radar-api.git
cd radar-api
bun install
cp .env.selfhost.example .env
```

Set the following values in `.env` for a local development session:

```dotenv
PORT=8080
DATABASE_URL=postgres://USER:PASSWORD@localhost:5432/radar?sslmode=disable
JWT_SECRET=replace-with-a-long-random-secret
JWT_SESSION_DURATION_SECONDS=7200
FRONTEND_URL=http://localhost:3000
PUBLIC_API_URL=http://localhost:8080
SCAN_WORKER_PROVIDER=local
SCAN_WORKER_IMAGE=chmod351/radar:latest
SCAN_WORKER_NETWORK=radar_net
SELF_HOST_API_URL=http://host.docker.internal:8080
DOCKER_SOCKET_PATH=/var/run/docker.sock
RADAR_WEBHOOK_SECRET=replace-with-a-random-secret-of-at-least-32-characters
```

Create the Docker network used by the local worker if it does not already exist:

```bash
docker network create radar_net
```

Start the API:

```bash
bun run dev
```

test

```bash
docker start radar-api-test-postgres
docker logs --tail 80 radar-api-test-postgres
docker exec radar-api-test-postgres \
  pg_isready -U postgres -d radar_test
bun -e 'import { db, initializeDatabase } from "./infra/db"; await initializeDatabase(); await db.close();'
bun run test
or
bun test --timeout 15000
```

On startup, the API connects to PostgreSQL and applies pending database migrations. The service listens on port `8080` by default. Set `PORT` to change it.

**Local worker connectivity:** the worker runs in a container and must be able to reach the API at `SELF_HOST_API_URL`. Use an address reachable from that container, not `localhost` (which refers to the worker container itself). The API mounts the Docker socket when launched through the repository's Compose configuration.

### Environment variables

| Variable                             | Required / default                                                       | Purpose                                                                                 |
| ------------------------------------ | ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------- |
| `DATABASE_URL`                       | Required                                                                 | PostgreSQL connection string. Startup fails if it is absent; migrations run on startup. |
| `JWT_SECRET`                         | Required                                                                 | Secret used to sign and verify user session tokens.                                     |
| `JWT_SESSION_DURATION_SECONDS`       | `7200`                                                                   | Lifetime of authenticated sessions, in seconds.                                         |
| `PORT`                               | `8080`                                                                   | HTTP port used by Bun.                                                                  |
| `FRONTEND_URL`                       | `http://localhost:3000`                                                  | Allowed browser origin for API CORS.                                                    |
| `PUBLIC_API_URL`                     | Required for ECS scans; otherwise falls back to local URL in startup log | Publicly reachable API base URL, used to construct the worker webhook callback.         |
| `SCAN_WORKER_PROVIDER`               | `ecs` in application code; set `local` for local Docker execution        | Selects local Docker worker or ECS/Fargate dispatch.                                    |
| `SCAN_WORKER_IMAGE`                  | `chmod351/radar:latest` in local worker configuration                    | Docker image used to execute scans.                                                     |
| `SCAN_WORKER_NETWORK`                | `radar_net`                                                              | Docker network shared with the local worker.                                            |
| `SELF_HOST_API_URL`                  | `http://radar-api:8080` in the self-host example                         | API URL the local worker uses for callbacks.                                            |
| `DOCKER_SOCKET_PATH`                 | `/var/run/docker.sock`                                                   | Docker daemon socket used by local worker dispatch.                                     |
| `RADAR_WEBHOOK_SECRET`               | Required for authenticated worker callbacks; at least 32 characters      | Shared secret used to sign/verify scan webhook messages.                                |
| `AWS_REGION` or `AWS_DEFAULT_REGION` | Required for ECS provider                                                | AWS region for ECS task dispatch.                                                       |
| `ECS_CLUSTER`                        | Required for ECS provider                                                | ECS cluster in which scan tasks are launched.                                           |
| `ECS_TASK_DEFINITION`                | Required for ECS provider                                                | Fargate task definition used for scans.                                                 |
| `ECS_CONTAINER_NAME`                 | Required for ECS provider                                                | Container name receiving scan command and runtime environment.                          |
| `ECS_SUBNETS`                        | Required for ECS provider                                                | Comma-separated subnet IDs for task networking.                                         |
| `ECS_SECURITY_GROUPS`                | Required for ECS provider                                                | Comma-separated security group IDs for task networking.                                 |
| `ECS_ASSIGN_PUBLIC_IP`               | `ENABLED`                                                                | Whether the Fargate task receives a public IP; accepts `ENABLED` or `DISABLED`.         |

The checked-in `.env.selfhost.example` is a starter for worker/self-host configuration, not a complete development environment: add `DATABASE_URL`, `JWT_SECRET`, and the URLs/secrets appropriate to your deployment. Never commit real credentials or webhook secrets.

### Docker Compose

The repository's `docker-compose.yml` runs the API and provides a tools profile for the worker image. It expects an existing external Docker network and a configured `.env`. For local scans, explicitly set `SCAN_WORKER_PROVIDER=local`; the Compose default is `ecs`. PostgreSQL is external to this Compose file.

## Business capabilities

Radar API exposes the following product capabilities:

- Scan orchestration and scan lifecycle tracking.
- Live scan progress/events for the dashboard.
- Asset inventory, scan snapshots, and detailed target views.
- Scan summaries, last/current scan views, and scan history.
- Historical delta and custom scan-to-scan comparisons.
- Grouping assets by IP and viewing hosts that share an IP.
- Contextual asset criticality and priority classification.
- Vulnerability intelligence and organization-level CVE inventory.
- IP and infrastructure enrichment, including IP geolocation.
- PDF scan report generation and download.
- User authentication, tenant isolation, organization membership, invitations, and role-based access.

## How the API connects to the worker

The API owns scan authorization, organization context, scan records, and result persistence. When a scan is requested, it dispatches execution according to `SCAN_WORKER_PROVIDER`:

- **Local:** the API starts the Radar worker through Docker. The worker must share a Docker network with the API and be able to reach the callback URL.
- **ECS/Fargate:** the API calls AWS ECS `RunTask` using the configured cluster, task definition, container, subnets, security groups, and region.

The worker performs the scan and sends its results and lifecycle events back to `POST /api/webhook`. The callback URL includes the tenant and organization context. The API validates the shared `RADAR_WEBHOOK_SECRET`, processes the events, updates scan/asset data, computes scan deltas, and exposes the completed results to the dashboard.

For ECS, configure the API's AWS credentials/permissions through the deployment's IAM role or credential provider and grant it permission to launch the task and pass the task role. The Fargate task must have network access to `PUBLIC_API_URL`.
