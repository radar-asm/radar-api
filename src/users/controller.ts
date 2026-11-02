import { type EmailService } from "../../helpers/emailService";
import type { AuthContext, TenantType } from "../types";
import { type UserService } from "./service";
import { SignJWT, jwtVerify } from "jose";
import { JWT_SECRET, JWT_SESSION_EXPIRATION_SECONDS } from "../auth";
import { isEmail } from "validator";
import { AppError, Errors, createErrorResponse } from '../../helpers/errorHelper';
import { password } from 'bun';

export class UserController {
  constructor(
    private userService: UserService,
  ) { }

  register = async (req: Request): Promise<Response> => {
    const body = (await req.json()) as {
      email: string;
      tenantType: TenantType;
      password: string;
      companyName: string;
    };

    if (!body.password || !body.email || !body.tenantType) {
      return createErrorResponse("MISSING_REQUIRED_FIELDS", "Email, password, and tenantType are required.", 400)
    }
    if (!isEmail(body.email)) {
      return createErrorResponse("INVALID_EMAIL_FORMAT", "The provided email address is invalid.", 400)
    }
    if (body.password.length < 8) {
      return createErrorResponse("PASSWORD_TOO_SHORT", "PASSWORD_TOO_SHORT", 400)
    }
    if (body.tenantType !== "company_internal" && body.tenantType !== "mssp_auditor") {
      return createErrorResponse("INVALID_TENANT_TYPE", "The provided tenantType is not supported.", 400)
    }

    const cleanEmail = body.email.trim().toLowerCase();
    const emailParts = cleanEmail.split("@");
    const domainRoot = emailParts[1];

    if (emailParts.length < 2 || !domainRoot) {
      return createErrorResponse("INVALID_EMAIL_FORMAT", "The provided email address is invalid.", 400)
    }

    const tenantName = `${domainRoot} Workspace`;

    try {
      const result = await this.userService.registerUser({
        email: cleanEmail,
        password: body.password,
        companyName: tenantName,
        tenantType: body.tenantType,
        domainRoot: domainRoot,
      });

      return Response.json(
        {
          status: "success",
          message: "User registered successfully.",
          data: result,
        },
        { status: 201 },
      );
    } catch (error) {
      console.error("[CONTROLLER ERROR] Registration failed:", error);
      if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  };

  login = async (req: Request): Promise<Response> => {
    try {
      const body = (await req.json()) as { email?: string; password?: string };
      if (!body.email || !body.password) {
        return Response.json(
          {
            error: "MISSING_REQUIRED_FIELDS",
            message: "Email and password are required.",
          },
          { status: 400 },
        );
      }

      const email = body.email.trim().toLowerCase()

      const { user, tenant, jwt } = await this.userService.login(email, body.password)

      return new Response(
        JSON.stringify({
          status: "success",
          message: "Login successful.",
          token: jwt,
          tokenType: "Bearer",
          expiresIn: JWT_SESSION_EXPIRATION_SECONDS,
          user: {
            email: user.email,
            role: user.role,
            tenant_type: tenant?.tenant_type,
          },
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            Pragma: "no-cache",
          },
        },
      );
    } catch (error) {
      console.error("[LOGIN ERROR]", error);
      if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  };

  async getUserById(req: Request): Promise<Response> {
    const urlObj = new URL(req.url);
    const userId: string | null = urlObj.searchParams.get("userId");
    if (!userId) {
      return Response.json(
        {
          error: "BAD_REQUEST",
          message: "Missing 'userId' query parameter.",
        },
        { status: 400 },
      );
    }
    const id: number = Number(userId);
    try {
      const user = await this.userService.getUserById(id);
      return Response.json({ status: 200, body: user });
    } catch (error) {
      console.error("[UserController.getUserById] Error:", error);
      if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  }

  async verifyEmail(req: Request): Promise<Response> {
    try {
      const url = new URL(req.url);
      const token = url.searchParams.get("token");
      console.log("[EMAIL VERIFICATION:]", { token });
      if (!token) {
        return Response.json(
          {
            error: "MISSING_TOKEN",
            message: "Verification token is required.",
          },
          { status: 400 },
        );
      }

      const { payload } = await jwtVerify(token, JWT_SECRET);
      const tenantId = payload.userId;
      const email = payload.email;
      const purpose = payload.purpose;
      console.log("[VALIDATION PAYLOAD:]", tenantId, email, purpose);
      if (purpose !== "email_verification") {
        return Response.json(
          {
            error: "INVALID_TOKEN_PURPOSE",
            message: "The provided token is not valid for email verification.",
          },
          { status: 400 },
        );
      }
      if (typeof tenantId !== "number" || tenantId <= 0 || typeof email !== "string") {
        return Response.json(
          {
            error: "MALFORMED_TOKEN_PAYLOAD",
            message: "Token payload structure is invalid.",
          },
          { status: 400 },
        );
      }

      const user = await this.userService.findUserByEmail(email.trim().toLowerCase());
      console.log("[USER FOUND BY EMAIL:]", { user });
      if (!user || user.tenant_id !== tenantId) {
        console.log("[USER NOT FOUND ERROR:]", user?.id, tenantId);
        return Response.json(
          {
            error: "USER_NOT_FOUND",
            message: "User associated with this token was not found.",
          },
          { status: 404 },
        );
      }
      if (user.status === "active") {
        return Response.json({ message: "Account is already verified." }, { status: 200 });
      }

      const isUserActive = await this.userService.activateUser(user.id);
      console.log("[VALIDATING USER:]", isUserActive);
      return Response.json({ message: "Account verified successfully." }, { status: 200 });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error("[UserController.verifyEmail] Error:", message);
      if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  }

  async getTenantOrganizations(req: Request, context: AuthContext): Promise<Response> {
    try {
      const organizations = await this.userService.getTenantOrganizations(
        context.tenantId,
        context.userId,
      );
      return Response.json({ data: organizations }, { status: 200 });
    } catch (error) {
      console.error("[Tenant Organizations]", error);
      if (error instanceof AppError) {
        return createErrorResponse(error);
      }
      return createErrorResponse(Errors.InternalError());
    }
  }
}