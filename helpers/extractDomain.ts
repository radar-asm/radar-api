import { parse } from "tldts";
import validator from "validator";

/**
 * Extrae el dominio raíz a partir del email de un usuario.
 * Pensado para usuarios internos/corporativos (ej: pedro@infra.banco.com.ar -> banco.com.ar).
 */
export function extractRootDomain(email: string): string {
  if (!email || typeof email !== "string") {
    throw new Error("Bad Email format");
  }

  const trimmed = email.trim();

  // 1. Validar sintaxis y seguridad del email usando validator
  if (!validator.isEmail(trimmed)) {
    throw new Error("Bad Email format");
  }

  const parts = trimmed.split("@");

  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error("Bad Email format");
  }

  const rawDomain = parts[1].toLowerCase();

  // 2. Parse con tldts para determinar el dominio raíz (maneja ccTLDs como .com.ar)
  const parsed = parse(rawDomain, { allowPrivateDomains: true });
  const rootDomain = parsed.domain;

  // Si no se pudo resolver un dominio raíz válido
  if (!rootDomain) {
    throw new Error("Bad Email format");
  }

  return rootDomain;
}
