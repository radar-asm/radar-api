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
  console.log("[VERIFY WEBHOOK SIGNATURE RECIEVED DATA]", {
    timestamp,
    eventId,
    signature,
    requestTarget,
    rawBody,
    secret,
  });
  if (!timestamp || !eventId || !signature || !secret || secret.length < 32) {
    console.log(
      "[VERIFY WEBHOOK SIGNATURE BASIC FAIL]",
      timestamp,
      eventId,
      signature,
      secret,
      secret?.length,
    );
    return { valid: false };
  }

  if (!/^[0-9a-f-]{36}$/i.test(eventId) || !/^[0-9a-f]{64}$/i.test(signature)) {
    console.log(
      "[VERIFY WEBHOOK SIGNATURE REGEX FAIL]",
      !/^[0-9a-f-]{36}$/i.test(eventId),
      !/^[0-9a-f]{64}$/i.test(signature),
    );
    return { valid: false };
  }

  const timestampSeconds = Number(timestamp);
  console.log(
    "[VERIFY WEBHOOK SIGNATURE TIMESTAPS VALIDATION]",
    !Number.isSafeInteger(timestampSeconds),
  );
  if (!Number.isSafeInteger(timestampSeconds)) return { valid: false };

  const currentSeconds = Math.floor(now / 1000);
  if (Math.abs(currentSeconds - timestampSeconds) > MAX_CLOCK_SKEW_SECONDS) {
    return { valid: false };
  }

  const signedPayload = `${timestamp}.${eventId}.${requestTarget}.${rawBody}`;
  const expected = createHmac("sha256", secret).update(signedPayload).digest();
  const received = Buffer.from(signature, "hex");

  if (received.length !== expected.length || !timingSafeEqual(received, expected)) {
    return { valid: false };
  }

  return { valid: true, eventId };
}
