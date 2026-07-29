// src/shared/utils/domain.ts


// i need to immprove this function to handle more complex cases like subdomains and country code TLDs
export function extractRootDomain(email: string): string {
  const partdomain = email.split("@")
  if (!partdomain || !partdomain[1]) {
    throw new Error("Bad Email format")
  }
  const domain = partdomain[1].toLowerCase().trim();
  const parts = domain.split(".");

  // 1. Caso estándar global: empresa.com, radar.net (longitud 2)
  if (parts.length === 2) {
    return domain;
  }

  // 2. Si tiene 3 o más partes (ej: juan@ventas.mercadolibre.com o pedro@infra.banco.com.ar)
  if (parts.length > 2) {
    const lastPart = parts[parts.length - 1];
    const penaltyPart = parts[parts.length - 2];   // "com", "org", "banco"

    // Big Latam + Uruguay y Colombia
    const latamSufixes = ["ar", "cl", "mx", "br", "uy", "co"];
    const corporateTypes = ["com", "org", "net", "gov", "gob", "edu"];

    if (!lastPart || !penaltyPart) {
      throw new Error("Bad Email format")
    }
    // ¿Termina en algo tipo .com.ar, .com.mx, .org.br?
    if (latamSufixes.includes(lastPart) && corporateTypes.includes(penaltyPart)) {
      // Nos quedamos con los últimos 3 bloques: "banco.com.ar"
      return parts.slice(-3).join(".");
    }

    // Si no es un sufijo de país regional, es un subdominio común de un .com global
    // Ejemplo: "ventas.mercadolibre.com" -> Nos quedamos con los últimos 2: "mercadolibre.com"
    return parts.slice(-2).join(".");
  }

  return domain;
}
