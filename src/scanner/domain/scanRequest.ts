import { z } from "zod";
import { isValidUrl } from "../../../helpers/isValidUrl";

export const StartScanRequestSchema = z.object({
  target: z
    .string()
    .trim()
    .min(1, "target is required")
    .transform((value: string, context): string => {
      const withProtocol = /^[a-z][a-z\d+.-]*:\/\//i.test(value) ? value : `https://${value}`;
      try {
        const url = new URL(withProtocol);
        if (url.protocol !== "http:" && url.protocol !== "https:") {
          context.addIssue({ code: "custom", message: "target must use HTTP or HTTPS" });
          return z.NEVER;
        }
        const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
        if (!isValidUrl(hostname)) {
          context.addIssue({ code: "custom", message: "target must be a valid public domain" });
          return z.NEVER;
        }
        return hostname;
      } catch {
        context.addIssue({ code: "custom", message: "target must be a valid URL or hostname" });
        return z.NEVER;
      }
    }),
  isOsintMode: z.boolean().optional(),
});

export type StartScanRequest = z.infer<typeof StartScanRequestSchema>;
