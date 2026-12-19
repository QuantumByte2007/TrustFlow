// Calls to the TrustFlow API. Same origin, cookie login; every call that changes something carries the
// X-TrustFlow header, which the server requires (CSRF guard, src/trustflow/web/security.py).

export class ApiError extends Error {
  constructor(public status: number, message: string, public reasons: string[] = []) {
    super(message);
  }
}

// ---- the selected project (ADR 0007): /api/x is sent as /api/projects/{project}/x --------------------------

let project: string | null = null;
const WORKSPACE_WIDE = /^\/api\/(me|login|logout|workspace|projects)(\/|$|\?)/;

export function setProject(p: string | null) {
  project = p;
}

export function currentProject(): string | null {
  return project;
}

/** The URL for the selected project. Workspace-wide calls (login, the project list) are left as they are. */
export function scoped(url: string): string {
  if (!project || !url.startsWith("/api/") || WORKSPACE_WIDE.test(url)) return url;
  return `/api/projects/${encodeURIComponent(project)}${url.slice(4)}`;
}

/** The terminal's WebSocket path for the selected project. */
export function wsPath(path: string): string {
  return project ? `/ws/projects/${encodeURIComponent(project)}${path}` : `/ws${path}`;
}

async function call<T>(method: string, url: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-TrustFlow"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const resp = await fetch(scoped(url), {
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

/** A multipart form (files): the browser sets the boundary, so no Content-Type here. */
export async function postForm<T>(url: string, form: FormData): Promise<T> {
  const resp = await fetch(scoped(url), {
    method: "POST", headers: { Accept: "application/json", "X-TrustFlow": "1" }, credentials: "same-origin", body: form,
  });
  const text = await resp.text();
  const data = text ? safeJson(text) : null;
  if (!resp.ok) {
    const detail = (data as { detail?: unknown } | null)?.detail;
    throw new ApiError(resp.status, typeof detail === "string" ? detail : `${resp.status} ${resp.statusText}`);
  }
  return data as T;
}
