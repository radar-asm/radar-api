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
      return Response.json({ error: "Missing Required Fields" }, { status: 400 });
    }
    if (!isEmail(body.email)) {
      return Response.json({ error: "Invalid email format" }, { status: 400 });
    }
    if (body.password.length < 8) {
      return Response.json(
        { error: "Password must be at least 8 characters long" },
        { status: 400 },
      );
    }
    if (body.tenantType !== "company_internal" && body.tenantType !== "mssp_auditor") {
      return Response.json({ error: "Invalid tenantType" }, { status: 400 });
    }

    const cleanEmail = body.email.trim().toLowerCase();
    const emailParts = cleanEmail.split("@");
    const domainRoot = emailParts[1];

    if (emailParts.length < 2 || !domainRoot) {
      return Response.json(
        {
          error: "Invalid email format",
        },
        { status: 400 },
      );
    }
    const userExists = await this.userService.findUserByEmail(cleanEmail);
    if (userExists) {
      return Response.json({ error: "El email ya está registrado" }, { status: 400 });
    }

    const tenantName = body.companyName || `${domainRoot} Workspace`;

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
          message: "User registered",
          data: result,
        },
        { status: 201 },
      );
    } catch (error) {
      console.error("[CONTROLLER ERROR] Falló el registro:", error);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  };

  login = async (req: Request): Promise<Response> => {
    try {
      const body = (await req.json()) as { email?: string; password?: string };
      if (!body.email || !body.password) {
        return Response.json({ error: "Missing fields" }, { status: 400 });
      }

      const user = await this.userService.findUserByEmail(body.email.trim().toLowerCase());
      if (!user) {
        return Response.json({ error: "Credenciales inválidas" }, { status: 401 });
      }

      console.log("[USER LOGGED IN:]", user);
      const isPasswordValid = await Bun.password.verify(body.password, user.password_hash);
      if (!isPasswordValid) {
        return Response.json({ error: "Credenciales inválidas" }, { status: 401 });
      }

      const tenant = await this.userService.getTenantById(user.tenant_id);
      console.log("[TENANT y USER ID:]", tenant, user.id);

      if (user.status !== "active") {
        return Response.json(
          { error: "Usuario no validado", message: "Confirma tu email para iniciar sesión." },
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
          message: "Login exitoso",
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
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  };

  async getUserById(req: Request): Promise<Response> {
    const urlObj = new URL(req.url);
    const userId: string | null = urlObj.searchParams.get("userId");
    if (!userId) {
      return new Response("Bad Request", { status: 400 });
    }
    const id: number = Number(userId);
    try {
      const user = await this.userService.getUserById(id);
      return Response.json({ status: 200, body: user });
    } catch (e) {
      /* handle error */
      console.error("[UserController.getUserById] Error:", e);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }

  async verifyEmail(req: Request): Promise<Response> {
    try {
      const url = new URL(req.url);
      const token = url.searchParams.get("token");
      console.log("[EMAIL VERIFICATION:]", { token });
      if (!token) {
        return Response.json({ error: "Token missing" }, { status: 400 });
      }

      const { payload } = await jwtVerify(token, JWT_SECRET);
      const tenantId = payload.userId;
      const email = payload.email;
      const purpose = payload.purpose;
      console.log("[VALIDATION PAYLOAD:]", tenantId, email, purpose);
      if (purpose !== "email_verification") {
        return Response.json({ error: "Token inválido" }, { status: 400 });
      }
      if (typeof tenantId !== "number" || tenantId <= 0 || typeof email !== "string") {
        return Response.json({ error: "Token inválido" }, { status: 400 });
      }

      const user = await this.userService.findUserByEmail(email.trim().toLowerCase());
      console.log("[USER FOUND BY EMAIL:]", { user });
      if (!user || user.tenant_id !== tenantId) {
        console.log("[USER NOT FOUND ERROR:]", user?.id, tenantId);
        return Response.json({ error: "Usuario no encontrado" }, { status: 404 });
      }
      if (user.status === "active") {
        return Response.json({ message: "Cuenta ya verificada" }, { status: 200 });
      }

      const isUserActive = await this.userService.activateUser(user.id);
      console.log("[VALIDATING USER:]", isUserActive);
      return Response.json({ message: "Cuenta verificada correctamente" }, { status: 200 });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error("[UserController.verifyEmail] Error:", message);
      return Response.json({ error: message || "Invalid token" }, { status: 400 });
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
      /* handle error */
      console.error("[Tenant Organizations]", e);
      return Response.json({ error: "Something Went Wrong" }, { status: 500 });
    }
  }
}
