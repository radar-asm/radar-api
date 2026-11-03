export class StreamService {
  private openConnections = new Map<number, Set<ReadableStreamDefaultController>>();

  createClientStream(userId: number): ReadableStream {
    let heartbeatTimer: NodeJS.Timeout;
    let currentController: ReadableStreamDefaultController;

    return new ReadableStream({
      start: (controller) => {
        currentController = controller;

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
    if (!userConns || userConns.size === 0) return;

    const payload = `data: ${JSON.stringify(data)}\n\n`;

    userConns.forEach((controller) => {
      try {
        controller.enqueue(payload);
      } catch {
        userConns.delete(controller);
        if (userConns.size === 0) {
          this.openConnections.delete(userId);
        }
      }
    });
  }
}