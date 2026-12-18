// Calls to the TrustFlow API. Same origin, cookie login; every call that changes something carries the
// X-TrustFlow header, which the server requires (CSRF guard, src/trustflow/web/security.py).

export class ApiError extends Error {
  constructor(public status: number, message: string, public reasons: string[] = []) {
    super(message);
  }
}

async function call<T>(method: string, url: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-TrustFlow"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const resp = await fetch(url, {
    method, headers, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await resp.text();
  const data = text ? safeJson(text) : null;
  if (!resp.ok) {
    const detail = (data as { detail?: unknown } | null)?.detail;
    if (detail && typeof detail === "object" && "refused" in detail) {
      const reasons = (detail as { refused: string[] }).refused;
      throw new ApiError(resp.status, reasons.join("; "), reasons);
    }
    const message = typeof detail === "string" ? detail : `${resp.status} ${resp.statusText}`;
    throw new ApiError(resp.status, message);
  }
  return data as T;
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

export const api = {
  get: <T>(url: string) => call<T>("GET", url),
  post: <T>(url: string, body?: unknown) => call<T>("POST", url, body ?? {}),
};
