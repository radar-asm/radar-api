export function createErrorResponse(
  errorOrCode: AppError | string,
  message?: string,
  status?: number,
  extra: Record<string, unknown> = {},
): Response {
  // Si recibe una instancia de AppError
  if (errorOrCode instanceof AppError) {
    return Response.json(
      {
        error: errorOrCode.code,
        message: errorOrCode.message,
        ...errorOrCode.extra,
      },
      { status: errorOrCode.statusCode },
    );
  }

  // Si se le pasan los parámetros de forma manual
  return Response.json(
    {
      error: errorOrCode,
      message: message ?? "An unexpected error occurred.",
      ...extra,
    },
    { status: status ?? 500 },
  );
}

// types/errors.ts
export class AppError extends Error {
  public readonly code: string;
  public readonly statusCode: number;
  public readonly extra: Record<string, unknown>;

  constructor(
    code: string,
    message: string,
    statusCode: number = 400,
    extra: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "AppError";
    this.code = code;
    this.statusCode = statusCode;
    this.extra = extra;

    // Mantiene el prototype chain correcto al extender de Error en TS
    Object.setPrototypeOf(this, AppError.prototype);
  }
}

export const ERROR = {
  UNAUTHORIZED: "UNAUTHORIZED",
  INTERNAL_SERVER_ERROR: "INTERNAL_SERVER_ERROR",
  NOT_FOUND: "NOT_FOUND",
  BAD_REQUEST: "BAD_REQUEST",
  MISSING_REQUIRED_FIELDS: "MISSING_REQUIRED_FIELDS",
  INVALID_CREDENTIALS: "INVALID_CREDENTIALS",
  FORBIDEN: "FORBIDEN",
} as const;
// Catálogo de errores centralizado (en inglés y tipado correctamente)
export const Errors = {
  MissingFields: (message = "Missing required fields."): AppError =>
    new AppError(ERROR.MISSING_REQUIRED_FIELDS, message, 400),
  NotFound: (message = "Not Found."): AppError => new AppError(ERROR.NOT_FOUND, message, 404),
  InvalidCredentials: (message = "Invalid credentials."): AppError =>
    new AppError(ERROR.INVALID_CREDENTIALS, message, 400),
  InvalidDomain: (message = "The provided domain is invalid."): AppError =>
    new AppError("INVALID_DOMAIN", message, 400),
  InvalidIdFormat: (message = "Bad Request: Invalid ID format."): AppError =>
    new AppError("INVALID_ID_FORMAT", message, 400),

  OrgNotVerified: (extra: Record<string, unknown> = {}): AppError =>
    new AppError(
      "ORGANIZATION_NOT_VERIFIED",
      "Organization does not exist or verification is required.",
      403,
      extra,
    ),
  BadRequest: (message = "Bad request."): AppError => new AppError(ERROR.BAD_REQUEST, message, 400),

  UserNotInOrg: (extra: Record<string, unknown> = {}): AppError =>
    new AppError(ERROR.FORBIDEN, "You do not belong to this organization.", 403, extra),
  Unauthenticated: (message = "You are not authenticated."): AppError =>
    new AppError(ERROR.UNAUTHORIZED, message, 401),
  UnauthorizedRole: (message = "You do not have permission to perform this action."): AppError =>
    new AppError(ERROR.UNAUTHORIZED, message, 403),

  InternalError: (message = "An internal server error occurred."): AppError =>
    new AppError(ERROR.INTERNAL_SERVER_ERROR, message, 500),
};
