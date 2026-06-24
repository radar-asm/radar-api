import { isValidUrl } from "../../helpers/isValidUrl";
import type { OrganizationService } from "./service";

export class OrganizationRepository{

  constructor(private service:OrganizationService){}

  async findOrgByDomainOrCreate(domain:string){

    if (domain && isValidUrl(domain)) {
      const orgId= await this.service.fingOrCreateOrganization(domain)
      return orgId
    }
    return null
  }
}
