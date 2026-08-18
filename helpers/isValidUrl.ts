import { parse } from "tldts";

export function isValidUrl(input: string): boolean {
  const value = input?.trim();
  if (!value) return false;

  const cleanedValue = value.replace(/\/$/, "");
  const parsed = parse(cleanedValue);
  const domain = parsed.domain ?? null;

  if (!domain || parsed.isIp || /^localhost$/i.test(domain)) {
    return false;
  }

  return domain.includes(".");
}
