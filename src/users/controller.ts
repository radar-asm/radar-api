import type { UserService } from "./service";
import { SignJWT, jwtVerify } from "jose"; // Librería estándar, rápida y limpia para Bun
const JWT_SECRET = new TextEncoder().encode(
  process.env.JWT_SECRET || "super-secret-key-radar-12345",
);

export class UserController {
  constructor(private userService: UserService) {}

  register = async (req: Request): Promise<Response> => {
    const body = (await req.json()) as {
      email: string;
      tenantType: "company_internal" | "consultancy";
      password: string;
      companyName: string;
    };

    if (!body.password || !body.email || !body.tenantType) {
      return Response.json({ error: "Missing Required Fields" }, { status: 400 });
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

      // 1. Buscamos el usuario completo en la DB
      const user = await this.userService.findUserByEmail(body.email.trim().toLowerCase());
      if (!user) {
        return Response.json({ error: "Credenciales inválidas" }, { status: 401 });
      }

      // 2. Verificamos la contraseña nativamente con Bun
      const isPasswordValid = await Bun.password.verify(body.password, user.password_hash);
      if (!isPasswordValid) {
        return Response.json({ error: "Credenciales inválidas" }, { status: 401 });
      }

      // 3. Traemos el plan de su Tenant (para saber si es 'free' o 'premium')
      const tenant = await this.userService.getTenantById(user.tenant_id);

      // 4. Firmamos el JWT con la info que el middleware va a necesitar para los candados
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

      // 5. Devolvemos la respuesta metiendo el JWT adentro de una Cookie HttpOnly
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
            // 🟢 Set-Cookie nativa segura: el Front no la puede tocar con JS, previene XSS
            "Set-Cookie": `auth_token=${jwt}; HttpOnly; Path=/; Max-Age=7200; SameSite=Lax; ${process.env.NODE_ENV === "production" ? "Secure;" : ""}`,
          },
        },
      );
    } catch (error) {
      console.error("[LOGIN ERROR]", error);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  };
}
