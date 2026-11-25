import { z } from "zod";
import type { RadarWebhookRequest } from "../src/types";

const scanIdSchema = z.union([z.number().int().nonnegative(), z.string().regex(/^\d+$/)]);

const webhookPayloadSchema = z
  .object({
    scanId: scanIdSchema,
    analysis_phase: z.union([z.literal(2), z.literal(3)]).optional(),
    analysis_state: z.enum(["partial", "complete", "failed"]).optional(),
    analysis_confidence: z.enum(["low", "medium", "high"]).optional(),
    evidence: z
      .object({
        dns: z.boolean(),
        asn: z.boolean(),
        http: z.boolean(),
        whois: z.boolean(),
        nmap: z.boolean(),
        whatweb: z.boolean(),
      })
      .optional(),
  })
  .passthrough();

const webhookSchema = z
  .object({
    event: z.string().min(1),
    status: z.enum(["process", "processing", "success", "completed", "failed", "partial"]),
    payload: webhookPayloadSchema,
  })
  .passthrough();

export function parseRadarWebhook(input: unknown): RadarWebhookRequest {
  return webhookSchema.parse(input) as unknown as RadarWebhookRequest;
}
