import type http from "node:http";
import {
  hashLoginSecret,
  isValidLoginSecret,
  verifyLoginSecret,
} from "./password.js";
import type { AuthRateLimiter } from "./rateLimit.js";
import type { SessionInfo, SessionStore } from "./sessions.js";
import { AccountExistsError, type AccountStore } from "./store.js";

export const USERNAME_RE = /^[A-Za-z0-9_]{3,32}$/;
export const MAX_API_BODY_BYTES = 8 * 1024; // 8 KiB
export const MIN_PUBLIC_KEY_B64_LENGTH = 4;
export const MAX_PUBLIC_KEY_B64_LENGTH = 2048;
export const DEFAULT_ALLOWED_ORIGIN = "http://localhost:5173";

const STANDARD_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const USER_KEYS_PATH_RE = /^\/api\/users\/([^/]+)\/keys$/;

export interface AccountApiDeps {
  accountStore: AccountStore;
  sessionStore: SessionStore;
  rateLimiter: AuthRateLimiter;
  allowedOrigin?: string;
  now?: () => number;
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("Request body exceeds 8 KiB limit");
  }
}

class InvalidJsonError extends Error {
  constructor() {
    super("Request body must be a JSON object");
  }
}

export function isValidUsername(value: unknown): value is string {
  return typeof value === "string" && USERNAME_RE.test(value);
}

/**
 * Validates that a public key field is a bounded standard Base64 string.
 * The server intentionally does NOT parse SPKI DER bytes because it never
 * performs asymmetric cryptography on behalf of clients.
 */
export function isValidPublicKeySpki(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  if (
    value.length < MIN_PUBLIC_KEY_B64_LENGTH ||
    value.length > MAX_PUBLIC_KEY_B64_LENGTH ||
    value.length % 4 !== 0
  ) {
    return false;
  }
  if (!STANDARD_BASE64_RE.test(value)) {
    return false;
  }
  const decoded = Buffer.from(value, "base64");
  return decoded.length > 0 && decoded.toString("base64") === value;
}

function resolveAllowedOrigin(override?: string): string {
  if (override && override.trim().length > 0) {
    return override.trim();
  }
  const envOrigin = process.env.ALLOWED_ORIGIN?.trim();
  if (envOrigin && envOrigin.length > 0) {
    return envOrigin;
  }
  return DEFAULT_ALLOWED_ORIGIN;
}

function getClientIp(req: http.IncomingMessage): string {
  // Rely on the TCP socket address rather than unverified X-Forwarded-For
  // headers so clients cannot spoof headers to bypass rate limits.
  const addr = req.socket.remoteAddress ?? "unknown";
  return addr.startsWith("::ffff:") ? addr.slice(7) : addr;
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: Record<string, unknown>,
  corsHeaders: Record<string, string>,
): void {
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    ...corsHeaders,
  });
  res.end(JSON.stringify(body));
}

function isJsonContentType(req: http.IncomingMessage): boolean {
  const header = req.headers["content-type"];
  if (!header) {
    return false;
  }
  const mediaType = header.split(";")[0]?.trim().toLowerCase();
  return mediaType === "application/json";
}

function readJsonBody(
  req: http.IncomingMessage,
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let overflow = false;

    req.on("data", (chunk: Buffer) => {
      if (overflow) {
        return;
      }
      totalBytes += chunk.byteLength;
      if (totalBytes > MAX_API_BODY_BYTES) {
        overflow = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (overflow) {
        reject(new PayloadTooLargeError());
        return;
      }
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        const parsed: unknown = JSON.parse(raw);
        if (
          typeof parsed !== "object" ||
          parsed === null ||
          Array.isArray(parsed)
        ) {
          reject(new InvalidJsonError());
          return;
        }
        resolve(parsed as Record<string, unknown>);
      } catch {
        reject(new InvalidJsonError());
      }
    });

    req.on("error", reject);
  });
}

function extractBearerToken(req: http.IncomingMessage): string | null {
  const auth = req.headers.authorization;
  if (typeof auth !== "string") {
    return null;
  }
  const match = /^Bearer\s+(\S+)$/i.exec(auth.trim());
  return match ? match[1] : null;
}

function requireSession(
  req: http.IncomingMessage,
  sessionStore: SessionStore,
): { token: string; session: SessionInfo } | null {
  const token = extractBearerToken(req);
  if (!token) {
    return null;
  }
  const session = sessionStore.validateSession(token);
  if (!session) {
    return null;
  }
  return { token, session };
}

/**
 * Creates the HTTP request handler for health checks and account/session APIs.
 * Never logs request bodies, login secrets, or session tokens.
 */
export function createHttpHandler(
  deps: AccountApiDeps,
): (req: http.IncomingMessage, res: http.ServerResponse) => void {
  const allowedOrigin = resolveAllowedOrigin(deps.allowedOrigin);
  const now = deps.now ?? Date.now;
  const corsHeaders: Record<string, string> = {
    "Access-Control-Allow-Origin": allowedOrigin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    Vary: "Origin",
  };

  async function handleRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    const method = req.method ?? "GET";
    const rawUrl = req.url ?? "/";
    const pathname = rawUrl.split("?")[0] ?? "/";

    if (method === "OPTIONS") {
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }

    if (method === "GET" && pathname === "/health") {
      res.writeHead(200, {
        "Content-Type": "application/json",
        ...corsHeaders,
      });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }

    if (method === "GET" && pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/plain", ...corsHeaders });
      res.end("E2EE Blind Relay Server");
      return;
    }

    if (method === "POST" && pathname === "/api/register") {
      if (!isJsonContentType(req)) {
        sendJson(
          res,
          415,
          { error: "Content-Type must be application/json" },
          corsHeaders,
        );
        return;
      }

      const ip = getClientIp(req);
      const regLimit = deps.rateLimiter.consumeRegistrationAttempt(ip);
      if (!regLimit.allowed) {
        sendJson(
          res,
          429,
          { error: "too many registration attempts, try again later" },
          corsHeaders,
        );
        return;
      }

      let body: Record<string, unknown>;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          sendJson(res, 413, { error: "payload too large" }, corsHeaders);
          return;
        }
        sendJson(res, 400, { error: "invalid JSON body" }, corsHeaders);
        return;
      }

      const {
        username,
        loginSecret,
        rsaPublicKeySpki,
        ecdsaPublicKeySpki,
      } = body;

      if (!isValidUsername(username)) {
        sendJson(
          res,
          400,
          { error: "username must match ^[A-Za-z0-9_]{3,32}$" },
          corsHeaders,
        );
        return;
      }
      if (!isValidLoginSecret(loginSecret)) {
        sendJson(
          res,
          400,
          { error: "loginSecret must be Base64 of 32 bytes" },
          corsHeaders,
        );
        return;
      }
      if (
        !isValidPublicKeySpki(rsaPublicKeySpki) ||
        !isValidPublicKeySpki(ecdsaPublicKeySpki)
      ) {
        sendJson(
          res,
          400,
          { error: "invalid public key SPKI format" },
          corsHeaders,
        );
        return;
      }

      const canonical = username.toLowerCase();
      const { passwordHash, passwordSalt } = await hashLoginSecret(loginSecret);

      try {
        await deps.accountStore.createAccount({
          username: canonical,
          passwordHash,
          passwordSalt,
          createdAt: now(),
          rsaPublicKeySpki,
          ecdsaPublicKeySpki,
        });
      } catch (err) {
        if (err instanceof AccountExistsError) {
          sendJson(
            res,
            409,
            { error: "username already exists" },
            corsHeaders,
          );
          return;
        }
        throw err;
      }

      // Registration intentionally does not issue a session token; the client
      // logs in afterwards so registration and session issuance stay decoupled.
      sendJson(res, 201, { username: canonical }, corsHeaders);
      return;
    }

    if (method === "POST" && pathname === "/api/login") {
      if (!isJsonContentType(req)) {
        sendJson(
          res,
          415,
          { error: "Content-Type must be application/json" },
          corsHeaders,
        );
        return;
      }

      let body: Record<string, unknown>;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          sendJson(res, 413, { error: "payload too large" }, corsHeaders);
          return;
        }
        sendJson(res, 400, { error: "invalid JSON body" }, corsHeaders);
        return;
      }

      const { username, loginSecret } = body;
      if (!isValidUsername(username) || !isValidLoginSecret(loginSecret)) {
        sendJson(
          res,
          400,
          { error: "invalid username or loginSecret format" },
          corsHeaders,
        );
        return;
      }

      const canonical = username.toLowerCase();
      const ip = getClientIp(req);
      const loginLimit = deps.rateLimiter.checkLoginAllowed(canonical, ip);
      if (!loginLimit.allowed) {
        sendJson(
          res,
          429,
          { error: "too many failed login attempts, try again later" },
          corsHeaders,
        );
        return;
      }

      const account = await deps.accountStore.getAccount(canonical);
      const ok = await verifyLoginSecret(loginSecret, account);
      if (!ok || !account) {
        deps.rateLimiter.recordLoginFailure(canonical, ip);
        sendJson(
          res,
          401,
          { error: "invalid username or password" },
          corsHeaders,
        );
        return;
      }

      deps.rateLimiter.resetLoginFailures(canonical, ip);
      const session = deps.sessionStore.createSession(account.username);
      sendJson(
        res,
        200,
        {
          token: session.token,
          expiresAt: session.expiresAt,
          username: account.username,
          rsaPublicKeySpki: account.rsaPublicKeySpki,
          ecdsaPublicKeySpki: account.ecdsaPublicKeySpki,
        },
        corsHeaders,
      );
      return;
    }

    if (method === "POST" && pathname === "/api/logout") {
      const auth = requireSession(req, deps.sessionStore);
      if (!auth) {
        sendJson(res, 401, { error: "unauthorized" }, corsHeaders);
        return;
      }
      deps.sessionStore.revokeSession(auth.token);
      sendJson(res, 200, { ok: true }, corsHeaders);
      return;
    }

    if (method === "GET") {
      const userMatch = USER_KEYS_PATH_RE.exec(pathname);
      if (userMatch) {
        const auth = requireSession(req, deps.sessionStore);
        if (!auth) {
          sendJson(res, 401, { error: "unauthorized" }, corsHeaders);
          return;
        }

        let targetUsername: string;
        try {
          targetUsername = decodeURIComponent(userMatch[1]);
        } catch {
          sendJson(res, 400, { error: "invalid username" }, corsHeaders);
          return;
        }

        if (!isValidUsername(targetUsername)) {
          sendJson(res, 400, { error: "invalid username" }, corsHeaders);
          return;
        }

        const account = await deps.accountStore.getAccount(
          targetUsername.toLowerCase(),
        );
        if (!account) {
          sendJson(res, 404, { error: "user not found" }, corsHeaders);
          return;
        }

        sendJson(
          res,
          200,
          {
            username: account.username,
            rsaPublicKeySpki: account.rsaPublicKeySpki,
            ecdsaPublicKeySpki: account.ecdsaPublicKeySpki,
          },
          corsHeaders,
        );
        return;
      }
    }

    if (method === "POST" && pathname === "/api/keys") {
      const auth = requireSession(req, deps.sessionStore);
      if (!auth) {
        sendJson(res, 401, { error: "unauthorized" }, corsHeaders);
        return;
      }

      if (!isJsonContentType(req)) {
        sendJson(
          res,
          415,
          { error: "Content-Type must be application/json" },
          corsHeaders,
        );
        return;
      }

      let body: Record<string, unknown>;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          sendJson(res, 413, { error: "payload too large" }, corsHeaders);
          return;
        }
        sendJson(res, 400, { error: "invalid JSON body" }, corsHeaders);
        return;
      }

      const { loginSecret, rsaPublicKeySpki, ecdsaPublicKeySpki } = body;
      if (!isValidLoginSecret(loginSecret)) {
        sendJson(
          res,
          400,
          { error: "loginSecret must be Base64 of 32 bytes" },
          corsHeaders,
        );
        return;
      }
      if (
        !isValidPublicKeySpki(rsaPublicKeySpki) ||
        !isValidPublicKeySpki(ecdsaPublicKeySpki)
      ) {
        sendJson(
          res,
          400,
          { error: "invalid public key SPKI format" },
          corsHeaders,
        );
        return;
      }

      const account = await deps.accountStore.getAccount(auth.session.username);
      const ok = await verifyLoginSecret(loginSecret, account);
      if (!ok || !account) {
        sendJson(
          res,
          401,
          { error: "invalid username or password" },
          corsHeaders,
        );
        return;
      }

      await deps.accountStore.replacePublicKeys(
        account.username,
        rsaPublicKeySpki,
        ecdsaPublicKeySpki,
      );
      sendJson(
        res,
        200,
        {
          username: account.username,
          rsaPublicKeySpki,
          ecdsaPublicKeySpki,
        },
        corsHeaders,
      );
      return;
    }

    sendJson(res, 404, { error: "not found" }, corsHeaders);
  }

  return (req, res) => {
    void handleRequest(req, res).catch((err) => {
      console.error("Unhandled HTTP request error:", err instanceof Error ? err.message : "unknown error");
      if (!res.headersSent) {
        sendJson(res, 500, { error: "internal server error" }, corsHeaders);
      } else if (!res.writableEnded) {
        res.end();
      }
    });
  };
}
