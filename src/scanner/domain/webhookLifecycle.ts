export type ScanWebhookEventKind = "heartbeat" | "completed" | "failed" | "host" | "activity";

/**
 * Classify by the explicit event name, never by a generic status field.
 * A completed phase (for example phase-1) is not a completed scan.
 */
export function classifyScanWebhookEvent(event: string): ScanWebhookEventKind {
  if (event === "scan:heartbeat") return "heartbeat";
  if (event === "scan:finished" || event === "scan:completed") return "completed";
  if (event === "scan:failed") return "failed";
  if (event === "host:discovered" || event === "host:updated") return "host";
  return "activity";
}
