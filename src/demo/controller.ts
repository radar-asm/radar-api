import { AppError, Errors, createErrorResponse } from "../../helpers/errorHelper";
import type { DemoSessionService } from "./service";

export function isGuestDemoEnabled(): boolean {
  return process.env.DEMO_GUEST_ENABLED === "true";
}

export class DemoController {
  constructor(
    private demoSessionService: DemoSessionService,
    private isEnabled: () => boolean = isGuestDemoEnabled,
  ) {}

  /**
   * POST /api/auth/guest — issues a read-only session for the demo organization.
   * Takes no credentials and ignores any request body.
   */
  createGuestSession = async (_req: Request): Promise<Response> => {
    if (!this.isEnabled()) {
      return createErrorResponse("NOT_FOUND", "Guest access is not enabled.", 404);
    }

    try {
      const { token, expiresIn, identity } = await this.demoSessionService.issueGuestSession();
      return Response.json(
        {
          status: "success",
          message: "Guest session issued.",
          token,
          tokenType: "Bearer",
          expiresIn,
          sessionKind: "guest",
          readOnly: true,
          organizationId: identity.organizationId,
          user: {
            email: identity.email,
            role: identity.role,
            tenant_type: identity.tenantType,
          },
        },
        {
          status: 200,
          headers: { "Cache-Control": "no-store", Pragma: "no-cache" },
        },
      );
    } catch (error) {
      if (error instanceof AppError) return createErrorResponse(error);
      console.error("[DEMO] Failed to issue guest session:", error);
      return createErrorResponse(Errors.InternalError());
    }
  };
}
