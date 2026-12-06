import { createHmac, timingSafeEqual } from "node:crypto";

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

export type WebhookSignatureResult = { valid: true; eventId: string } | { valid: false };

export function verifyWebhookSignature({
  timestamp,
  eventId,
  signature,
  requestTarget,
  rawBody,
  secret,
  now = Date.now(),
}: WebhookSignatureInput): WebhookSignatureResult {
  console.info("[WEBHOOK AUTH] Verification input", {
    timestamp,
    eventId,
    signaturePresent: Boolean(signature),
    signatureFormatValid: signature ? /^[0-9a-f]{64}$/i.test(signature) : false,
    secretConfigured: Boolean(secret),
    secretLengthValid: Boolean(secret && secret.length >= 32),
    requestTarget,
    bodyBytes: Buffer.byteLength(rawBody),
  });
  if (!timestamp || !eventId || !signature || !secret || secret.length < 32) {
    console.warn("[WEBHOOK AUTH] Missing required header or invalid secret configuration");
    return { valid: false };
  }

  if (!/^[0-9a-f-]{36}$/i.test(eventId) || !/^[0-9a-f]{64}$/i.test(signature)) {
    console.warn("[WEBHOOK AUTH] Invalid event ID or signature format", {
      eventIdValid: /^[0-9a-f-]{36}$/i.test(eventId),
      signatureFormatValid: /^[0-9a-f]{64}$/i.test(signature),
    });
    return { valid: false };
  }

  const timestampSeconds = Number(timestamp);
  console.info("[WEBHOOK AUTH] Timestamp parsed", {
    timestampValid: Number.isSafeInteger(timestampSeconds),
  });
  if (!Number.isSafeInteger(timestampSeconds)) return { valid: false };

  const currentSeconds = Math.floor(now / 1000);
  const timestampDeltaSeconds = currentSeconds - timestampSeconds;
  if (Math.abs(timestampDeltaSeconds) > MAX_CLOCK_SKEW_SECONDS) {
    console.warn("[WEBHOOK AUTH] Timestamp outside allowed window", {
      timestampDeltaSeconds,
      maxClockSkewSeconds: MAX_CLOCK_SKEW_SECONDS,
    });
    return { valid: false };
  }

  const signedPayload = `${timestamp}.${eventId}.${requestTarget}.${rawBody}`;
  const expected = createHmac("sha256", secret).update(signedPayload).digest();
  const received = Buffer.from(signature, "hex");

  if (received.length !== expected.length || !timingSafeEqual(received, expected)) {
    console.warn("[WEBHOOK AUTH] HMAC mismatch", { eventId, requestTarget });
    return { valid: false };
  }

  console.info("[WEBHOOK AUTH] Signature valid", { eventId, timestampDeltaSeconds });
  return { valid: true, eventId };
}
