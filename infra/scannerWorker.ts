import { ECSClient, RunTaskCommand } from "@aws-sdk/client-ecs";
import { Errors } from "../helpers/errorHelper";
import type { AuthContext } from "../src/types";
import localScannerWorker from "./localScannerWorker";
import { getScanWorkerProvider } from "./scanWorkerConfig";

function assertNever(value: never): never {
  void value;
  throw new Error("Invalid scan worker provider state.");
}

type ScanWorkerInput = {
  body: { target?: string; isOsintMode?: boolean };
  isOsint: boolean;
  context: AuthContext;
  targetOrgId: number;
  scanId: number;
};

export default async function dispatchScanWorker(input: ScanWorkerInput): Promise<void> {
  const provider = getScanWorkerProvider();

  switch (provider) {
    case "local":
      await localScannerWorker(input);
      return;
    case "ecs":
      await cloudWorker(input);
      return;
    default:
      return assertNever(provider);
  }
}

async function cloudWorker({
  body,
  isOsint,
  context,
  targetOrgId,
  scanId,
}: ScanWorkerInput): Promise<void> {
  if (!body.target) {
    throw Errors.InvalidDomain();
  }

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


function buildWebhookUrl(publicApiUrl: string, tenantId: number, organizationId: number): string {
  const webhookUrl = new URL("/api/webhook", publicApiUrl);
  webhookUrl.searchParams.set("tenant_id", String(tenantId));
  webhookUrl.searchParams.set("org_id", String(organizationId));
  return webhookUrl.toString();
}

function getWebhookSecret(): string {
  const secret = process.env.RADAR_WEBHOOK_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error("RADAR_WEBHOOK_SECRET must contain at least 32 characters.");
  }
  return secret;
}
