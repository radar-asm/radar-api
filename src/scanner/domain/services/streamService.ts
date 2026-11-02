// En tu ScanService o un StreamService dedicado
export class StreamService {
  private openConnections = new Map<number, Set<ReadableStreamDefaultController>>();

  // Registra la conexión y maneja los heartbeats/controladores
  createClientStream(userId: number): ReadableStream {
    let heartbeatTimer: NodeJS.Timeout;
    let currentController: ReadableStreamDefaultController;

    return new ReadableStream({
      start: (controller) => {
        currentController = controller;

        // Limpiar conexiones anteriores del mismo usuario si corresponde...
        if (!this.openConnections.has(userId)) {
          this.openConnections.set(userId, new Set());
        }
        this.openConnections.get(userId)!.add(controller);

        console.log(`[StreamService] Cliente conectado. UserId: ${userId}`);
        controller.enqueue(`data: {"status":"connected"}\n\n`);

        heartbeatTimer = setInterval(() => {
          try {
            controller.enqueue(":\n\n");
          } catch {
            this.cleanup(userId, controller, heartbeatTimer);
          }
        }, 5000);
      },
      cancel: () => {
        this.cleanup(userId, currentController, heartbeatTimer);
      },
    });
  }

  private cleanup(userId: number, controller: ReadableStreamDefaultController, timer: NodeJS.Timeout) {
    if (timer) clearInterval(timer);
    const userConns = this.openConnections.get(userId);
    if (userConns) {
      userConns.delete(controller);
      if (userConns.size === 0) this.openConnections.delete(userId);
    }
  }

  public sendToUser(userId: number, data: any) {
    const userConns = this.openConnections.get(userId);
    if (userConns) {
      userConns.forEach((controller) => {
        controller.enqueue(`data: ${JSON.stringify(data)}\n\n`);
      });
    }
  }
}