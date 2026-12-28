export class HttpProblem extends Error {
  readonly code: string;
  readonly requestId: string | null;
  readonly status: number;

  constructor(status: number, code: string, requestId: string | null = null) {
    const stableCode = stableProblemCode(code);
    super(stableCode);
    this.name = "HttpProblem";
    this.status = status;
    this.code = stableCode;
    this.requestId = requestId;
  }
}

const genericProblemCode = "PLATFORM_REQUEST_REJECTED";
const namespacedProblemCodePattern = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+){1,15}$/;
const constantProblemCodePattern = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){0,15}$/;
const requestIdPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function stableProblemCode(value: unknown): string {
  if (typeof value !== "string" || value.length > 96) return genericProblemCode;
  return namespacedProblemCodePattern.test(value) || constantProblemCodePattern.test(value) ? value : genericProblemCode;
}

function problemRequestId(body: unknown): string | null {
  if (typeof body !== "object" || body === null || !("requestId" in body) || typeof body.requestId !== "string") return null;
  return requestIdPattern.test(body.requestId) ? body.requestId : null;
}

export async function requestJSONResponse<T>(
  path: string,
  init?: RequestInit
): Promise<{ body: T; headers: Headers; status: number }> {
  const response = await requestPlatform(path, {
    ...init,
    cache: "no-store",
    headers: {
      Accept: "application/json",
      ...init?.headers
    }
  });

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new HttpProblem(response.status, "INVALID_PLATFORM_RESPONSE");
  }

  if (!response.ok) {
    const code = typeof body === "object" && body !== null && "code" in body ? stableProblemCode(body.code) : genericProblemCode;
    throw new HttpProblem(response.status, code, problemRequestId(body));
  }

  return { body: body as T, headers: response.headers, status: response.status };
}

// Only an invalidation signal crosses this boundary. Never publish credentials,
// request bodies, paths, responses or command results to presentation code.
const invalidations = new Set<() => void>();

export function subscribePlatformInvalidation(clear: () => void) {
  invalidations.add(clear);
  return () => { invalidations.delete(clear); };
}

function invalidatesReads(path: string, method: string, status: number) {
  if (status === 401) return true;
  // The overview also probes audit access. Its owner discards that directory
  // on denial. A failed probe says nothing about, for example, group access.
  if (status === 403) return !/^\/api\/audit\/v1\/(?:platform\/)?records:query$/.test(path);
  if (method === "GET" || method === "HEAD") return false;
  // These are reads carried over POST. In particular, never expire a directory
  // just because the inbox renewed its long poll.
  if (method === "POST" && /:(?:query|watch|touch)$/.test(path.split("?")[0]!)) return false;
  if (method === "POST" && /^\/api\/(?:platform\/)?devops\/v1\/projects\/[^/]+\/(?:plan-check|verification-plan)$/.test(path)) return false;
  return status >= 200 && status < 300 || status >= 500;
}

// A browser reference is public, bound to the HttpOnly cookie by the server.
// Keep the existing repository/provider owner guards without retaining a
// reusable bearer in JavaScript or sending a cookie reference as a bearer.
export function requestPlatform(path: string, init?: RequestInit): Promise<Response> {
  const headers: Record<string, string> = init?.headers instanceof Headers || Array.isArray(init?.headers)
    ? Object.fromEntries(init.headers) : { ...init?.headers };
  const authorizationKey = Object.keys(headers).find((key) => key.toLowerCase() === "authorization");
  const authorization = authorizationKey ? headers[authorizationKey] : undefined;
  if (authorization?.startsWith("Bearer mxb1.")) {
    const reference = authorization.slice("Bearer ".length);
    if (!/^mxb1\.[sr]\.[0-9a-f]{64}$/.test(reference)) throw new Error("INVALID_BROWSER_SESSION");
    delete headers[authorizationKey!];
    headers.Authorization = `MatrixSession ${reference}`;
    headers["Matrix-Browser-Transport"] = "cookie";
  }
  const method = init?.method?.toUpperCase() ?? "GET";
  const notify = (status: number) => {
    if (invalidations.size && invalidatesReads(path, method, status)) invalidations.forEach(clear => clear());
  };
  return fetch(path, { ...init, credentials: init?.credentials === "omit" ? "omit" : "same-origin", headers })
    .then(response => { notify(response.status); return response; }, error => {
      // A lost response is not proof the command was rolled back.
      notify(503);
      throw error;
    });
}

export async function requestJSON<T>(
  path: string,
  init?: RequestInit
): Promise<T> {
  return (await requestJSONResponse<T>(path, init)).body;
}

export function requestToken(prefix: string): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const value = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${prefix}${value}`;
}
