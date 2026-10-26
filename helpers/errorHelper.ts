// helpers/response.ts
export function createErrorResponse(
  error: string,
  message: string,
  status: number,
  extra: Record<string, unknown> = {}
): Response {
  return Response.json(
    {
      error,
      message,
      ...extra,
    },
    { status }
  );
}