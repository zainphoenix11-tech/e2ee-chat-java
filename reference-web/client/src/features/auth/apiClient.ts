/**
 * Typed HTTP client for `/api/*` account endpoints.
 *
 * Security rule: this module accepts ONLY the PBKDF2-derived `loginSecret`
 * (never the user's plaintext password) and never logs secrets or tokens.
 */

export interface RegisterRequest {
  username: string;
  loginSecret: string;
  rsaPublicKeySpki: string;
  ecdsaPublicKeySpki: string;
}

export interface RegisterResponse {
  username: string;
}

export interface LoginRequest {
  username: string;
  loginSecret: string;
}

export interface LoginResponse {
  token: string;
  expiresAt: number;
  username: string;
  rsaPublicKeySpki: string;
  ecdsaPublicKeySpki: string;
}

export interface ReplaceKeysRequest {
  loginSecret: string;
  rsaPublicKeySpki: string;
  ecdsaPublicKeySpki: string;
}

export interface ReplaceKeysResponse {
  username: string;
  rsaPublicKeySpki: string;
  ecdsaPublicKeySpki: string;
}

export interface UserKeysResponse {
  username: string;
  rsaPublicKeySpki: string;
  ecdsaPublicKeySpki: string;
}

export type FetchLike = typeof fetch;

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function getDefaultApiUrl(): string {
  const configured = import.meta.env.VITE_API_URL as string | undefined;
  if (configured && configured.trim().length > 0) {
    return configured.trim().replace(/\/+$/, "");
  }
  const host =
    typeof window !== "undefined" && window.location.hostname
      ? window.location.hostname
      : "localhost";
  return `http://${host}:8080`;
}

export function getDefaultWsUrl(): string {
  const configured = import.meta.env.VITE_WS_URL as string | undefined;
  if (configured && configured.trim().length > 0) {
    return configured.trim();
  }
  const host =
    typeof window !== "undefined" && window.location.hostname
      ? window.location.hostname
      : "localhost";
  return `ws://${host}:8080`;
}

async function requestJson<T>(
  url: string,
  init: RequestInit,
  fetchFn: FetchLike,
): Promise<T> {
  let response: Response;
  try {
    response = await fetchFn(url, init);
  } catch (err) {
    throw new ApiError(
      0,
      err instanceof Error && err.message
        ? `Unable to reach server: ${err.message}`
        : "Unable to reach server.",
    );
  }

  let parsedBody: Record<string, unknown> | null = null;
  try {
    const raw = (await response.json()) as unknown;
    if (typeof raw === "object" && raw !== null && !Array.isArray(raw)) {
      parsedBody = raw as Record<string, unknown>;
    }
  } catch {
    parsedBody = null;
  }

  if (!response.ok) {
    const serverMsg =
      parsedBody && typeof parsedBody.error === "string"
        ? parsedBody.error
        : `Request failed with status ${response.status}`;
    throw new ApiError(response.status, serverMsg);
  }

  if (!parsedBody) {
    throw new ApiError(response.status, "Invalid server response.");
  }

  return parsedBody as unknown as T;
}

export async function registerAccount(
  apiBaseUrl: string,
  payload: RegisterRequest,
  fetchFn: FetchLike = globalThis.fetch.bind(globalThis),
): Promise<RegisterResponse> {
  return requestJson<RegisterResponse>(
    `${apiBaseUrl}/api/register`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    },
    fetchFn,
  );
}

export async function loginAccount(
  apiBaseUrl: string,
  payload: LoginRequest,
  fetchFn: FetchLike = globalThis.fetch.bind(globalThis),
): Promise<LoginResponse> {
  return requestJson<LoginResponse>(
    `${apiBaseUrl}/api/login`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    },
    fetchFn,
  );
}

export async function logoutAccount(
  apiBaseUrl: string,
  token: string,
  fetchFn: FetchLike = globalThis.fetch.bind(globalThis),
): Promise<void> {
  try {
    await fetchFn(`${apiBaseUrl}/api/logout`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
  } catch {
    // Best-effort token revocation; local session memory is still cleared.
  }
}

export async function replaceAccountKeys(
  apiBaseUrl: string,
  token: string,
  payload: ReplaceKeysRequest,
  fetchFn: FetchLike = globalThis.fetch.bind(globalThis),
): Promise<ReplaceKeysResponse> {
  return requestJson<ReplaceKeysResponse>(
    `${apiBaseUrl}/api/keys`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(payload),
    },
    fetchFn,
  );
}

export async function fetchUserKeys(
  apiBaseUrl: string,
  token: string,
  username: string,
  fetchFn: FetchLike = globalThis.fetch.bind(globalThis),
): Promise<UserKeysResponse> {
  return requestJson<UserKeysResponse>(
    `${apiBaseUrl}/api/users/${encodeURIComponent(username)}/keys`,
    {
      method: "GET",
      headers: {
        Authorization: `Bearer ${token}`,
      },
    },
    fetchFn,
  );
}
