import { createHash, createHmac, timingSafeEqual } from "node:crypto";

const MAX_CLOCK_SKEW_SECONDS = 300;

export type WebhookSignatureInput = {
  timestamp: string | null;
  eventId: string | null;
  signature: string | null;
  requestTarget: string;
  rawBody: string;
  secret: string | undefined;
  now?: number;
};

export type WebhookSignatureFailureReason =
  | "missing_required_value"
  | "invalid_event_id"
  | "invalid_signature_format"
  | "invalid_timestamp"
  | "timestamp_out_of_window"
  | "signature_mismatch";

export type WebhookSignatureResult =
  | { valid: true; eventId: string }
  | {
      valid: false;
      reason: WebhookSignatureFailureReason;
      timestampDeltaSeconds?: number;
    };

export function verifyWebhookSignature({
  timestamp,
  eventId,
  signature,
  requestTarget,
  rawBody,
  secret,
  now = Date.now(),
}: WebhookSignatureInput): WebhookSignatureResult {
  const bodyBytes = Buffer.byteLength(rawBody);
  const bodySha256 = createHash("sha256").update(rawBody).digest("hex");
  console.info("[WEBHOOK AUTH] Verification started", {
    timestamp,
    eventId,
    signaturePresent: Boolean(signature),
    signatureFormatValid: signature ? /^[0-9a-f]{64}$/i.test(signature) : false,
    secretConfigured: Boolean(secret),
    secretLengthValid: Boolean(secret && secret.length >= 32),
    requestTarget,
    bodyBytes,
    bodySha256,
  });

  if (!timestamp || !eventId || !signature || !secret || secret.length < 32) {
    return { valid: false, reason: "missing_required_value" };
  }

  if (!/^[0-9a-f-]{36}$/i.test(eventId)) {
    return { valid: false, reason: "invalid_event_id" };
  }

  if (!/^[0-9a-f]{64}$/i.test(signature)) {
    return { valid: false, reason: "invalid_signature_format" };
  }

  const timestampSeconds = Number(timestamp);
  if (!Number.isSafeInteger(timestampSeconds)) {
    return { valid: false, reason: "invalid_timestamp" };
  }

  const currentSeconds = Math.floor(now / 1000);
  const timestampDeltaSeconds = currentSeconds - timestampSeconds;
  if (Math.abs(timestampDeltaSeconds) > MAX_CLOCK_SKEW_SECONDS) {
    return {
      valid: false,
      reason: "timestamp_out_of_window",
      timestampDeltaSeconds,
    };
  }

  const signedPayload = `${timestamp}.${eventId}.${requestTarget}.${rawBody}`;
  const expected = createHmac("sha256", secret).update(signedPayload).digest();
  const received = Buffer.from(signature, "hex");

  if (received.length !== expected.length || !timingSafeEqual(received, expected)) {
    return { valid: false, reason: "signature_mismatch" };
  }

  console.info("[WEBHOOK AUTH] Signature accepted", { eventId, timestampDeltaSeconds });
  return { valid: true, eventId };
}
