import { parse } from "tldts";

export const normalizeOrgDomain = (domain: string): string => {
  const normalized = (domain ?? "").trim().toLowerCase();
  if (!normalized) return "";

  const parsed = parse(normalized.replace(/\/$/, ""));
  const hostname = parsed.domain ?? parsed.hostname ?? "";

  if (!hostname) return "";

  return hostname.replace(/^www\./, "").replace(/:\d+$/, "").replace(/\.$/, "");
};