import { describe, test, expect, beforeEach, afterEach, setSystemTime } from "bun:test";
import createRateLimiter from "../../middlewares/rateLimit"; // Ajustá la ruta

describe("Middleware: Rate Limiter (Bun Native)", () => {
  let limiter: ReturnType<typeof createRateLimiter>;

  beforeEach(() => {
    // Congelamos el tiempo a un punto fijo para tener determinismo
    setSystemTime(new Date("2026-08-26T12:00:00.000Z"));
    // Instancia limpia con límite de 3 peticiones por minuto
    limiter = createRateLimiter({ windowMs: 60_000, max: 3 });
  });

  afterEach(() => {
    // Restauramos el reloj del sistema al tiempo real
    setSystemTime();
  });

  test("Debe permitir solicitudes por debajo del límite permitido (Retorna null)", () => {
    const req = new Request("https://api.radar.com/scan", {
      headers: { "x-forwarded-for": "192.168.1.50" },
    });

    expect(limiter(req)).toBeNull(); // Req 1
    expect(limiter(req)).toBeNull(); // Req 2
    expect(limiter(req)).toBeNull(); // Req 3
  });

  test("Debe retornar HTTP 429 con header 'Retry-After' cuando se supera el límite", () => {
    const req = new Request("https://api.radar.com/scan", {
      headers: { "x-forwarded-for": "10.0.0.1" },
    });

    // Agotamos las 3 peticiones de la ventana
    limiter(req);
    limiter(req);
    limiter(req);

    // La 4ta petición debe rebotar
    const response = limiter(req);

    expect(response).not.toBeNull();
    expect(response?.status).toBe(429);
    expect(response?.headers.get("Content-Type")).toBe("application/json");
    expect(response?.headers.get("Retry-After")).toBe("60"); // 60s restantes de la ventana
  });

  test("Debe reiniciar el contador de la IP una vez transcurrido el tiempo de la ventana (windowMs)", () => {
    const req = new Request("https://api.radar.com/scan", {
      headers: { "x-forwarded-for": "172.16.0.1" },
    });

    // Consumimos el cupo
    limiter(req);
    limiter(req);
    limiter(req);
    expect(limiter(req)?.status).toBe(429);

    // Avanzamos el tiempo del sistema 61 segundos hacia el futuro
    setSystemTime(new Date(Date.now() + 61_000));

    // La ventana expiró, debe volver a permitir solicitudes
    const freshReq = limiter(req);
    expect(freshReq).toBeNull();
  });

  test("Debe aislar los límites entre distintas IPs de origen (headers IP)", () => {
    const reqUserA = new Request("https://api.radar.com/scan", {
      headers: { "x-forwarded-for": "1.1.1.1" },
    });
    const reqUserB = new Request("https://api.radar.com/scan", {
      headers: { "x-real-ip": "2.2.2.2" },
    });

    // Bloqueamos a User A
    limiter(reqUserA);
    limiter(reqUserA);
    limiter(reqUserA);
    expect(limiter(reqUserA)?.status).toBe(429);

    // User B no se ve afectado por la actividad de User A
    expect(limiter(reqUserB)).toBeNull();
  });
});
