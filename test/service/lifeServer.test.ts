import { expect, test, describe } from "bun:test";
import { scoreLifeOfServer } from '../../src/scanner/domain/heuristics/calculateLifeOsServer';
import type { AnalyzedTarget } from '../../src/types';


describe("Stress Test: scoreLifeOfServer", () => {

  test("Falla por Omisión: El 401 (Auth Required) es una joya y da 0", () => {
    const mock = { status_code: 401, http_intel: { status: 401 } } as unknown as AnalyzedTarget;
    const score = scoreLifeOfServer(mock);


    expect(score).toBeGreaterThan(0);
  });

  test("Falla por Inflación: El 403 (Bloqueo) suma igual que un 200", () => {
    const mock200 = { status_code: 200 } as unknown as AnalyzedTarget;
    const mock403 = { status_code: 403 } as unknown as AnalyzedTarget;

    const score200 = scoreLifeOfServer(mock200);
    const score403 = scoreLifeOfServer(mock403);


    expect(score200).toBeGreaterThan(score403);
  });

  test("Falla por Inconsistencia: Status 0 pero vivo en Phase 2", () => {

    const mock = { status_code: 200, http_intel: { status: 0 } } as unknown as AnalyzedTarget;
    const score = scoreLifeOfServer(mock);
    console.log(score);

    const mockDead = { status_code: undefined, http_intel: { status: 0 } } as unknown as AnalyzedTarget;
    expect(scoreLifeOfServer(mockDead)).toBe(0);
  });

  test("Falla por Inconsistencia: Status 200 pero muerto en Phase 2", () => {

    const mock = { status_code: 200, http_intel: { status: 0 } } as unknown as AnalyzedTarget;
    const score = scoreLifeOfServer(mock);
    console.log(score);

    const mockDead = { status_code: 200, http_intel: { status: 0 } } as unknown as AnalyzedTarget;
    expect(scoreLifeOfServer(mockDead)).toBe(0);
  });
});
