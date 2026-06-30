import type { SQLiteOrganizationRepository } from "./repository";

export class OrganizationService {
  constructor(private repo: SQLiteOrganizationRepository) {}

  async fingOrCreateOrganization(domain: string): Promise<number> {
    const res = await this.repo.findOrCreate(domain);
    return res;
  }
}
