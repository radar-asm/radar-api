import { parse } from "tldts";

export const normalizeOrgDomain = (input: string): string => {
  if (!input) return "";
  const parsed = parse(input, { allowPrivateDomains: true });

  // parsed.domain siempre te devuelve el dominio raíz limpio
  // Ej: "http://www.sub.domain.com.ar:8080/path" -> "domain.com.ar"
  const rootDomain = parsed.domain || parsed.hostname || "";

  // Solo quitamos 'www.' en caso de que quede un hostname residual
  return rootDomain
    .replace(/^www\./, "")
    .toLowerCase()
    .trim();
};
