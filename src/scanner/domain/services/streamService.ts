export class StreamService {
  private openConnections = new Map<number, Set<ReadableStreamDefaultController>>();

  createClientStream(userId: number): ReadableStream {
    let heartbeatTimer: NodeJS.Timeout;
    let currentController: ReadableStreamDefaultController;

    return new ReadableStream({
      start: (controller): void => {
        currentController = controller;

        if (!this.openConnections.has(userId)) {
          this.openConnections.set(userId, new Set());
          console.log(
            `[StreamService] 🟢 Cliente SSE registrado. UserId: ${userId}. Total clientes activos: ${this.openConnections.size}`,
          );
        }
        this.openConnections.get(userId)!.add(controller);

        console.log(`[StreamService] Cliente conectado. UserId: ${userId}`);
        controller.enqueue(`data: {"status":"connected"}\n\n`);

        heartbeatTimer = setInterval((): void => {
          try {
            controller.enqueue(":\n\n");
          } catch {
            this.cleanup(userId, controller, heartbeatTimer);
          }
        }, 5000);
      },
      cancel: (): void => {
        this.cleanup(userId, currentController, heartbeatTimer);
        console.log(
          `[StreamService] 🔴 Cliente SSE desconectado. UserId: ${userId}. Total clientes activos: ${this.openConnections.size}`,
        );
      },
    });
  }

  private cleanup(
    userId: number,
    controller: ReadableStreamDefaultController,
    timer: NodeJS.Timeout,
  ): void {
    if (timer) clearInterval(timer);
    const userConns = this.openConnections.get(userId);
    if (userConns) {
      userConns.delete(controller);
      if (userConns.size === 0) this.openConnections.delete(userId);
    }
  }

  public sendToUser(userId: number, data: unknown): void {
    const userConns = this.openConnections.get(userId);
    if (!userConns || userConns.size === 0) {
      console.warn(
        `[StreamService] ⚠️ Intento de enviar evento al UserId ${userId}, pero NO hay ningún cliente SSE conectado.`,
      );
      return;
    }

    const payload = `data: ${JSON.stringify(data)}\n\n`;

    userConns.forEach((controller): void => {
      try {
        controller.enqueue(payload);
      } catch (err) {
        userConns.delete(controller);
        if (userConns.size === 0) {
          this.openConnections.delete(userId);
        }
        console.error(
          `[StreamService] ❌ Error escribiendo en el stream del UserId ${userId}:`,
          err,
        );
      }
    });
  }
}
