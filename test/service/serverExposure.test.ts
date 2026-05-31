import { expect, test, describe } from "bun:test";
import { scoreExposure } from "../../src/core/services/calculateExposure";
import type { AnalyzedTarget } from "../../src/core/entities/types";

describe("Stress Test: scoreExposure", () => {

  test("Falla por Omisión: Redis (6379) expuesto debería doler, pero da 0", () => {
    // Redis sin pass es un vector crítico, 
    const mock = { open_ports: [{ port: 6379 }] } as unknown as AnalyzedTarget;
    const score = scoreExposure(mock);
    
    expect(score).toBeGreaterThan(10); // Debería puntuar alto
  });

  test("Falla por Progresión: 6 puertos inofensivos valen más que 1 DB", () => {
    // Escenario A: Una base de datos MySQL (puerto 3306)
    const mockDB = { open_ports: [{ port: 3306 }] } as unknown as AnalyzedTarget;
    const scoreDB = scoreExposure(mockDB); // Da 40

    // Escenario B: Un servidor con 6 puertos 'basura' (ej. 81, 82, 83, 84, 85, 86)
    const mockTrash = { 
      open_ports: [
        { port: 81 }, { port: 82 }, { port: 83 }, { port: 84 }, { port: 85 }, { port: 86 },
      ], 
    } as unknown as AnalyzedTarget;
    const scoreTrash = scoreExposure(mockTrash); 

    expect(scoreDB).toBeGreaterThan(scoreTrash);
  });

  test("Falla de Combinación: SMB (445) es crítico, ¿suma lo suficiente?", () => {
    const mock = { open_ports: [{ port: 445 }] } as unknown as AnalyzedTarget;
    const score = scoreExposure(mock);
    
    expect(score).toBe(30);
  });
  test("Falla de Escalamiento: Un servidor con MySQL + Postgres + Redis debería ser más crítico que uno solo con MySQL", () => {
    const mockSingle = { open_ports: [{ port: 3306 }] } as unknown as AnalyzedTarget;
    const mockMultiple = { open_ports: [{ port: 3306 }, { port: 5432 }, { port: 6379 }] } as unknown as AnalyzedTarget;

    const scoreSingle = scoreExposure(mockSingle);
    const scoreMultiple = scoreExposure(mockMultiple);

    expect(scoreMultiple).toBeGreaterThan(scoreSingle);
  });
  test("Punto Ciego: Puertos inusuales pero peligrosos fuera de las listas", () => {
  // Puerto 3128 (Proxy) o 8081 (Alternativo)
    const mock = { open_ports: [{ port: 3128 }, { port: 8081 }] } as unknown as AnalyzedTarget;
    const score = scoreExposure(mock);

    expect(score).toBeGreaterThan(0); 
  });
  test("Cálculo de Techo: Verificando el máximo puntaje posible en un escenario de desastre", () => {
    const disasterMock = { 
      open_ports: [
        { port: 80 }, { port: 3306 }, { port: 22 }, { port: 445 }, { port: 8080 },
        { port: 1 }, { port: 2 }, { port: 3 }, { port: 4 }, { port: 5 }, { port: 6 }, 
      ], 
    } as unknown as AnalyzedTarget;

    const score = scoreExposure(disasterMock);
  
    expect(score).toBeGreaterThan(150);
  });
  test("Resiliencia al Ruido: Un solo puerto irrelevante no debería disparar alertas", () => {
    const mock = { open_ports: [{ port: 12345 }] } as unknown as AnalyzedTarget;
    const score = scoreExposure(mock);

    expect(score).toBeLessThan(20); 
  });
});
