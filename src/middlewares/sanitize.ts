import xss from "xss";

function sanitizeString(s: string): string {
  if (!s) return s;
  // Use xss library to sanitize HTML and scripts robustly
  const cleaned = xss(s, {
    whiteList: {}, // remove all tags by default
    stripIgnoreTag: true,
    stripIgnoreTagBody: ["script"],
  });
  // neutralize javascript: URIs just in case
  return cleaned
    .replace(/javascript:/gi, "")
    .trim()
    .replace(/[\t\n\r]+/g, " ");
}

function sanitizeObject(obj: unknown): unknown {
  if (obj === null || obj === undefined) return obj;
  if (typeof obj === "string") return sanitizeString(obj);
  if (typeof obj === "number" || typeof obj === "boolean") return obj;
  if (Array.isArray(obj)) return obj.map((v): unknown => sanitizeObject(v));
  if (typeof obj === "object") {
    const out: any = {};
    for (const [k, v] of Object.entries(obj)) {
      // skip prototype pollution attempts
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      out[k] = sanitizeObject(v);
    }
    return out;
  }
  return obj;
}

export async function sanitizeRequest(req: Request): Promise<Request> {
  try {
    const ct = req.headers.get("content-type") || "";
    if (!ct.includes("application/json")) return req;

    const json = await req.json();
    const sanitized = sanitizeObject(json);
    const body = JSON.stringify(sanitized);

    const headers = new Headers(req.headers);
    headers.set("content-type", "application/json");
    headers.set("content-length", String(new TextEncoder().encode(body).length));

    return new Request(req.url, {
      method: req.method,
      headers,
      body,
      redirect: req.redirect,
    });
  } catch {
    return req;
  }
}

export { sanitizeObject };
