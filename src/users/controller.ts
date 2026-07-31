import { type EmailService } from "../../helpers/emailService";
import type { TenantType } from "../types";
import { type UserService } from "./service";
import { SignJWT } from "jose";
import { JWT_SECRET } from "../auth";
import { isEmail } from 'validator';

export class UserController {
  constructor(
    private userService: UserService,
    private emailService: EmailService,
  ) { }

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
      return Response.json({ error: "Password must be at least 8 characters long" }, { status: 400 });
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

      await this.emailService.sendVerificationEmail(cleanEmail, "1234");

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

      const isPasswordValid = await Bun.password.verify(body.password, user.password_hash);
      if (!isPasswordValid) {
        return Response.json({ error: "Credenciales inválidas" }, { status: 401 });
      }

      const tenant = await this.userService.getTenantById(user.tenant_id);

      console.log("TENANT:", tenant);
      const jwt = await new SignJWT({
        userId: user.id,
        tenantId: user.tenant_id,
        role: user.role,
        planTier: tenant?.plan_tier || "free",
      })
        .setProtectedHeader({ alg: "HS256" })
        .setIssuedAt()
        .setExpirationTime("2h") // El token vence en 2 horas
        .sign(JWT_SECRET);

      return new Response(
        JSON.stringify({
          status: "success",
          message: "Login exitoso",
          user: { email: user.email, role: user.role },
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Set-Cookie": `auth_token=${jwt}; HttpOnly; Path=/; Max-Age=7200; SameSite=Strict; ${process.env.NODE_ENV === "production" ? "Secure;" : ""}`,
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
}
