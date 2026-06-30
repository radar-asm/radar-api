import { isValidUrl } from "../../helpers/isValidUrl";
import type { OrganizationService } from "./service";

export class OrganizationController {
  constructor(private service: OrganizationService) {}

  async findOrgByDomainOrCreate(inputTarget: string): Promise<number | null> {
    if (!inputTarget) return null;

    let targetClean = inputTarget.trim().toLowerCase();

    // 1. Curamos el string: Si no tiene protocolo, se lo agregamos temporalmente
    // para que el parser nativo de URL pueda procesarlo sin fallar.
    if (!targetClean.startsWith("http://") && !targetClean.startsWith("https://")) {
      targetClean = "https://" + targetClean;
    }

    // 2. Validamos con tu helper nativo
    if (!isValidUrl(targetClean)) {
      return null;
    }

    try {
      // 3. Usamos el objeto URL nativo para extraer el 'hostname' real (vuela puertos, rutas, slashes, etc.)
      // Ejemplo: "https://sub.mercadolibre.com/v1/api" -> "sub.mercadolibre.com"
      const urlObj = new URL(targetClean);
      let hostname = urlObj.hostname;

      // Quitamos el "www." si es que lo tiene
      if (hostname.startsWith("www.")) {
        hostname = hostname.substring(4);
      }

      // 4. Extraemos el dominio raíz real manejando excepciones comunes (.com.ar, .gob.ar, etc.)
      const parts = hostname.split(".");
      let rootDomain = hostname;

      if (parts.length > 2) {
        // Si termina en extensiones de dos letras típicas de países regionales (ej: .com.ar, .co.uk, .edu.br)
        const lastPart = parts[parts.length - 1];
        const secondToLastPart = parts[parts.length - 2];

        if (
          lastPart &&
          lastPart.length === 2 &&
          secondToLastPart &&
          secondToLastPart.length === 3
        ) {
          // Tomamos las últimas 3 partes: "empresa.com.ar"
          rootDomain = parts.slice(-3).join(".");
        } else {
          // Caso estándar: "sub.mercadolibre.com" -> Tomamos las últimas 2: "mercadolibre.com"
          rootDomain = parts.slice(-2).join(".");
        }
      }

      // 5. Llamamos al servicio con el dominio raíz limpio y estandarizado
      const orgId = await this.service.fingOrCreateOrganization(rootDomain);
      return Number(orgId);
    } catch (e) {
      console.error("[OrganizationController Error]:", e);
      return null;
    }
  }
}
