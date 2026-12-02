import { ECSClient, RunTaskCommand } from "@aws-sdk/client-ecs";
import { Errors } from "../helpers/errorHelper";
import type { AuthContext } from "../src/types";

type WorkerParams = {
  body: { target?: string; isOsintMode?: boolean };
  isOsint: boolean;
  context: AuthContext;
  targetOrgId: number;
  scanId: number;
};

type WorkerProvider = "local" | "ecs";

function getWorkerProvider(): WorkerProvider {
  const provider = process.env.SCAN_WORKER_PROVIDER || "local";
  if (provider !== "local" && provider !== "ecs") {
    throw new Error("SCAN_WORKER_PROVIDER must be either 'local' or 'ecs'");
  }
  return provider;
}

function getWebhookSecret(): string {
  const secret = process.env.RADAR_WEBHOOK_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error("RADAR_WEBHOOK_SECRET must contain at least 32 characters");
  }
  return secret;
}

function buildWebhookUrl(baseUrl: string, tenantId: number, organizationId: number): string {
  const url = new URL("/api/webhook", baseUrl);
  url.searchParams.set("tenant_id", String(tenantId));
  url.searchParams.set("org_id", String(organizationId));
  return url.toString();
}

async function runLocalDockerWorker({
  body,
  isOsint,
  context,
  targetOrgId,
  scanId,
}: WorkerParams): Promise<void> {
  if (!body.target) throw Errors.InvalidDomain();

  const dockerNetwork = process.env.RADAR_DOCKER_NETWORK || "radar-network";
  const workerImage = process.env.RADAR_WORKER_IMAGE || "chmod351/radar:latest";
  const internalApiUrl = process.env.RADAR_INTERNAL_API_URL || "http://radar-api:8080";
  const webhookUrl = buildWebhookUrl(internalApiUrl, context.tenantId, targetOrgId);
  const secret = getWebhookSecret();
  const containerName = `radar-worker-scan-${scanId}`;

  const command = [
    "docker",
    "run",
    "--detach",
    "--rm",
    "--name",
    containerName,
    "--network",
    dockerNetwork,
    "--env",
    `WEBHOOK_URL=${webhookUrl}`,
    "--env",
    `SCAN_ID=${scanId}`,
    "--env",
    `IS_OSINT=${isOsint}`,
    "--env",
    `RADAR_WEBHOOK_SECRET=${secret}`,
    workerImage,
    "run",
    "src/app/use-cases/index.ts",
    body.target.trim().toLowerCase(),
  ];

  const process = Bun.spawn(command, { stdout: "pipe", stderr: "pipe" });
  const [exitCode, stdout, stderr] = await Promise.all([
    process.exited,
    new Response(process.stdout).text(),
    new Response(process.stderr).text(),
  ]);

  if (exitCode !== 0) {
    console.error("[LocalWorker] Docker launch failed", { exitCode, stderr });
    throw new Error("Unable to dispatch scan to local Docker worker");
  }

  console.info("[LocalWorker] Worker container launched", {
    containerName,
    containerId: stdout.trim(),
  });
}

async function runEcsWorker({
  body,
  isOsint,
  context,
  targetOrgId,
  scanId,
}: WorkerParams): Promise<void> {
  if (!body.target) throw Errors.InvalidDomain();

  const publicApiUrl = process.env.PUBLIC_API_URL;
  const region = process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION;
  const cluster = process.env.ECS_CLUSTER;
  const taskDefinition = process.env.ECS_TASK_DEFINITION;
  const containerName = process.env.ECS_CONTAINER_NAME;
  const assignPublicIp = process.env.ECS_ASSIGN_PUBLIC_IP || "ENABLED";
  const subnets = (process.env.ECS_SUBNETS || "")
    .split(",")
    .map((subnet): string => subnet.trim())
    .filter(Boolean);
  const securityGroups = (process.env.ECS_SECURITY_GROUPS || "")
    .split(",")
    .map((securityGroup): string => securityGroup.trim())
    .filter(Boolean);

  if (
    !region ||
    !cluster ||
    !taskDefinition ||
    !containerName ||
    subnets.length === 0 ||
    securityGroups.length === 0 ||
    (assignPublicIp !== "ENABLED" && assignPublicIp !== "DISABLED") ||
    !publicApiUrl
  ) {
    console.error("[CloudWorker] ECS configuration is incomplete");
    throw new Error("Scan worker is not configured");
  }

  const webhookUrl = buildWebhookUrl(publicApiUrl, context.tenantId, targetOrgId);
  const ecsClient = new ECSClient({ region });
  const runTaskResponse = await ecsClient.send(
    new RunTaskCommand({
      cluster,
      taskDefinition,
      launchType: "FARGATE",
      networkConfiguration: {
        awsvpcConfiguration: {
          subnets,
          securityGroups,
          assignPublicIp,
        },
      },
      overrides: {
        containerOverrides: [
          {
            name: containerName,
            command: ["run", "src/app/use-cases/index.ts", body.target.trim().toLowerCase()],
            environment: [
              { name: "WEBHOOK_URL", value: webhookUrl },
              { name: "SCAN_ID", value: String(scanId) },
              { name: "IS_OSINT", value: String(isOsint) },
              { name: "RADAR_WEBHOOK_SECRET", value: getWebhookSecret() },
            ],
          },
        ],
      },
    }),
  );

  if (!runTaskResponse.tasks?.length || runTaskResponse.failures?.length) {
    console.error("[CloudWorker] ECS failed to run task", {
      failures: runTaskResponse.failures,
    });
    throw new Error("Unable to dispatch scan to worker");
  }

  console.info("[CloudWorker] ECS task launched", {
    taskArn: runTaskResponse.tasks[0]?.taskArn,
  });
}

export default async function dispatchWorker(params: WorkerParams): Promise<void> {
  const provider = getWorkerProvider();
  if (provider === "ecs") {
    await runEcsWorker(params);
    return;
  }
  await runLocalDockerWorker(params);
}
