import { type EmailService } from "../../helpers/emailService";
import type { AuthContext, TenantType } from "../types";
import { type UserService } from "./service";
import { SignJWT, jwtVerify } from "jose";
import { JWT_SECRET, JWT_SESSION_EXPIRATION_SECONDS } from "../auth";
import { isEmail } from "validator";

export class UserController {
  constructor(
    private userService: UserService,
    private emailService: EmailService,
  ) {}

  register = async (req: Request): Promise<Response> => {
    const body = (await req.json()) as {
      email: string;
      tenantType: TenantType;
      password: string;
      companyName: string;
    };

    if (!body.password || !body.email || !body.tenantType) {
      return Response.json(
        {
          error: "MISSING_REQUIRED_FIELDS",
          message: "Email, password, and tenantType are required.",
        },
        { status: 400 },
      );
    }
    if (!isEmail(body.email)) {
      return Response.json(
        {
          error: "INVALID_EMAIL_FORMAT",
          message: "The provided email address is invalid.",
        },
        { status: 400 },
      );
    }
    if (body.password.length < 8) {
      return Response.json(
        {
          error: "PASSWORD_TOO_SHORT",
          message: "Password must be at least 8 characters long.",
        },
        { status: 400 },
      );
    }
    if (body.tenantType !== "company_internal" && body.tenantType !== "mssp_auditor") {
      return Response.json(
        {
          error: "INVALID_TENANT_TYPE",
          message: "The provided tenantType is not supported.",
        },
        { status: 400 },
      );
    }

    const cleanEmail = body.email.trim().toLowerCase();
    const emailParts = cleanEmail.split("@");
    const domainRoot = emailParts[1];

    if (emailParts.length < 2 || !domainRoot) {
      return Response.json(
        {
          error: "INVALID_EMAIL_FORMAT",
          message: "The provided email address is invalid.",
        },
        { status: 400 },
      );
    }
    const userExists = await this.userService.findUserByEmail(cleanEmail);
    if (userExists) {
      return Response.json(
        {
          error: "USER_ALREADY_EXISTS",
          message: "An account with this email already exists.",
        },
        { status: 400 },
      );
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

      const verificationToken = await new SignJWT({
        userId: Number(result.tenantId),
        email: cleanEmail,
        purpose: "email_verification",
      })
        .setProtectedHeader({ alg: "HS256" })
        .setIssuedAt()
        .setExpirationTime("24h")
        .sign(JWT_SECRET);

      await this.emailService.sendVerificationEmail(cleanEmail, verificationToken);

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
      return Response.json(
        {
          error: "INTERNAL_SERVER_ERROR",
          message: "An unexpected error occurred during registration.",
        },
        { status: 500 },
      );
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

      const user = await this.userService.findUserByEmail(body.email.trim().toLowerCase());
      if (!user) {
        return Response.json(
          {
            error: "INVALID_CREDENTIALS",
            message: "Invalid email or password.",
          },
          { status: 401 },
        );
      }

      console.log("[USER LOGGED IN:]", user);
      const isPasswordValid = await Bun.password.verify(body.password, user.password_hash);
      if (!isPasswordValid) {
        return Response.json(
          {
            error: "INVALID_CREDENTIALS",
            message: "Invalid email or password.",
          },
          { status: 401 },
        );
      }

      const tenant = await this.userService.getTenantById(user.tenant_id);
      console.log("[TENANT y USER ID:]", tenant, user.id);

      if (user.status !== "active") {
        return Response.json(
          {
            error: "ACCOUNT_NOT_VERIFIED",
            message: "Please confirm your email to sign in.",
          },
          { status: 403 },
        );
      }

      const jwt = await new SignJWT({
        userId: user.id,
        tenantId: user.tenant_id,
        role: user.role,
        tenant_type: tenant?.tenant_type,
        planTier: tenant?.plan_tier || "premium",
        userStatus: user.status,
        purpose: "session",
      })
        .setProtectedHeader({ alg: "HS256" })
        .setIssuedAt()
        .setExpirationTime(`${JWT_SESSION_EXPIRATION_SECONDS}s`)
        .sign(JWT_SECRET);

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
      return Response.json(
        {
          error: "INTERNAL_SERVER_ERROR",
          message: "An unexpected error occurred during login.",
        },
        { status: 500 },
      );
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
    } catch (e) {
      console.error("[UserController.getUserById] Error:", e);
      return Response.json(
        {
          error: "INTERNAL_SERVER_ERROR",
          message: "Failed to retrieve user information.",
        },
        { status: 500 },
      );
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
      return Response.json(
        {
          error: "INVALID_OR_EXPIRED_TOKEN",
          message: message || "The verification token is invalid or expired.",
        },
        { status: 400 },
      );
    }
  }

  async getTenantOrganizations(req: Request, context: AuthContext): Promise<Response> {
    try {
      const organizations = await this.userService.getTenantOrganizations(
        context.tenantId,
        context.userId,
      );
      return Response.json({ data: organizations }, { status: 200 });
    } catch (e) {
      console.error("[Tenant Organizations]", e);
      return Response.json(
        {
          error: "INTERNAL_SERVER_ERROR",
          message: "Failed to retrieve tenant organizations.",
        },
        { status: 500 },
      );
    }
  }
}