export function isServerInfoTrustful(
  httpServer: string | null,
  nmapServer: string | null,
): boolean {
  if (!httpServer || !nmapServer) return false;

  const cleanHttp = httpServer.toLowerCase().split("/")[0]?.trim();
  const cleanNmap = nmapServer.toLowerCase().split(" ")[0]?.trim();

  if (cleanHttp === cleanNmap) return true;

  if (
    (cleanNmap && cleanHttp?.includes(cleanNmap)) ||
    (cleanHttp && cleanNmap?.includes(cleanHttp))
  )
    return true;

  return false;
}

// no estoy usando esta funcion tengo que reintegrarla tras la fase 3 para corroborar que no haya desinformacion entre el server detras detras y el server obtenido
