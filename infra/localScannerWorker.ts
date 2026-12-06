import { request } from "node:http";
import type { AuthContext } from "../src/types";

type LocalWorkerInput = {
  body: { target?: string; isOsintMode?: boolean };
  isOsint: boolean;
  context: AuthContext;
  targetOrgId: number;
  scanId: number;
};

type DockerResponse = {
  statusCode: number;
  body: string;
};

function dockerRequest(
  method: "POST",
  path: string,
  payload?: Record<string, unknown>,
): Promise<DockerResponse> {
  return new Promise((resolve, reject) => {
    const body = payload === undefined ? undefined : JSON.stringify(payload);
    const req = request(
      {
        socketPath: process.env.DOCKER_SOCKET_PATH ?? "/var/run/docker.sock",
        path,
        method,
        ...(body === undefined
          ? {}
          : {
              headers: {
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(body),
              },
            }),
      },
      (response) => {
        let responseBody = "";
        response.setEncoding("utf8");
        response.on("data", (chunk: string) => {
          responseBody += chunk;
        });
        response.on("end", () => {
          resolve({
            statusCode: response.statusCode ?? 500,
            body: responseBody,
          });
        });
      },
    );

    req.on("error", reject);
    req.setTimeout(15_000, () => {
      req.destroy(new Error("Docker daemon request timed out."));
    });
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function parseDockerError(response: DockerResponse, operation: string): Error {
  let detail = response.body;
  try {
    const parsed: unknown = JSON.parse(response.body);
    if (
      typeof parsed === "object" &&
      parsed !== null &&
      "message" in parsed &&
      typeof parsed.message === "string"
    ) {
      detail = parsed.message;
    }
  } catch {
    // Docker may return a plain-text error body.
  }

  return new Error(`Docker ${operation} failed (${response.statusCode}): ${detail}`);
}

export default async function localScannerWorker({
  body,
  isOsint,
  context,
  targetOrgId,
  scanId,
}: LocalWorkerInput): Promise<void> {
  if (!body.target) {
    throw new Error("A scan target is required to dispatch the local worker.");
  }

  const workerImage = process.env.SCAN_WORKER_IMAGE ?? "radar-worker:latest";
  const workerNetwork = process.env.SCAN_WORKER_NETWORK;
  const internalApiUrl = process.env.SELF_HOST_API_URL ?? "http://radar-api:8080";
  const webhookSecret = process.env.RADAR_WEBHOOK_SECRET ?? "";

  if (!workerNetwork) {
    throw new Error(
      "SCAN_WORKER_NETWORK must identify the Docker network used by the API and worker.",
    );
  }

  const webhookUrl = new URL("/api/webhook", internalApiUrl);
  webhookUrl.searchParams.set("tenant_id", String(context.tenantId));
  webhookUrl.searchParams.set("org_id", String(targetOrgId));

  const containerName = `radar-worker-scan-${scanId}`;
  const createResponse = await dockerRequest(
    "POST",
    `/containers/create?name=${encodeURIComponent(containerName)}`,
    {
      Image: workerImage,
      Env: [
        `SCAN_ID=${scanId}`,
        `IS_OSINT=${String(isOsint)}`,
        `WEBHOOK_URL=${webhookUrl.toString()}`,
        `RADAR_WEBHOOK_SECRET=${webhookSecret}`,
      ],
      Cmd: [
        "run",
        "radar.ts",
        body.target.trim().toLowerCase(),
        "--worker",
        String(scanId),
        String(isOsint),
        webhookUrl.toString(),
        webhookSecret,
      ],
      HostConfig: {
        NetworkMode: workerNetwork,
        AutoRemove: true,
      },
    },
  );

  if (createResponse.statusCode < 200 || createResponse.statusCode >= 300) {
    throw parseDockerError(createResponse, "container creation");
  }

  let containerId: string;
  try {
    const parsed: unknown = JSON.parse(createResponse.body);
    if (
      typeof parsed !== "object" ||
      parsed === null ||
      !("Id" in parsed) ||
      typeof parsed.Id !== "string"
    ) {
      throw new Error("Docker returned an invalid container ID.");
    }
    containerId = parsed.Id;
  } catch (error) {
    throw new Error(
      `Docker returned an invalid container creation response: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }

  const startResponse = await dockerRequest("POST", `/containers/${containerId}/start`);
  if (startResponse.statusCode < 200 || startResponse.statusCode >= 300) {
    throw parseDockerError(startResponse, "container start");
  }

  console.info("[LocalWorker] Worker container started", {
    scanId,
    containerId,
    image: workerImage,
  });
}
