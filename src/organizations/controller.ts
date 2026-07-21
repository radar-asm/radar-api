import { isValidUrl } from "../../helpers/isValidUrl";
import type { OrganizationService } from "./service";

export class OrganizationController {
  constructor(private service: OrganizationService) {}

  async findOrgByDomainOrCreate(inputTarget: string): Promise<number | null> {
    if (!inputTarget) return null;
  let targetClean = inputTarget.trim().toLowerCase();
    if (!targetClean.startsWith("http://") && !targetClean.startsWith("https://")) {
      targetClean = "https://" + targetClean;
    }
    if (!isValidUrl(targetClean)) {
      return null;
    }
    try {
        const urlObj = new URL(targetClean);
      let hostname = urlObj.hostname;
      if (hostname.startsWith("www.")) {
        hostname = hostname.substring(4);
      }
      const parts = hostname.split(".");
      let rootDomain = hostname;
      if (parts.length > 2) {
        const lastPart = parts[parts.length - 1];
        const secondToLastPart = parts[parts.length - 2];
        if (
          lastPart &&
          lastPart.length === 2 &&
          secondToLastPart &&
          secondToLastPart.length === 3
        ) {
          rootDomain = parts.slice(-3).join(".");
        } else {
          rootDomain = parts.slice(-2).join(".");
        }
      }
      const orgId = await this.service.fingOrCreateOrganization(rootDomain);
      return Number(orgId);
    } catch (e) {
      console.error("[OrganizationController Error]:", e);
      return null;
    }
  }
}
