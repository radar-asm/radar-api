import { parse } from "tldts";

/**
 * Extrae el dominio raíz a partir del email de un usuario.
 * Pensado para usuarios internos/corporativos (ej: pedro@infra.banco.com.ar -> banco.com.ar).
 */
export function extractRootDomain(email: string): string {
  if (!email || typeof email !== "string") {
    throw new Error("Bad Email format");
  }

  const parts = email.trim().split("@");

  // Debe haber exactamente un '@' y tener un dominio después de la @
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error("Bad Email format");
  }

  const rawDomain = parts[1].toLowerCase().trim();

  // Parse con tldts manejando ccTLD, subdominios y dominios internacionales
  const parsed = parse(rawDomain, { allowPrivateDomains: true });
  const rootDomain = parsed.domain;

  // Si no se puede determinar un dominio raíz válido (ej: sin TLD, IP o caracteres inválidos)
  if (!rootDomain) {
    throw new Error("Bad Email format");
  }

  return rootDomain;
}