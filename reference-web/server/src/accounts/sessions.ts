import crypto from "node:crypto";

export const SESSION_TOKEN_BYTES = 32;
export const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
export const DEFAULT_CLEANUP_INTERVAL_MS = 5 * 60 * 1000; // 5 minutes

export interface SessionInfo {
  username: string;
  expiresAt: number;
}

export interface IssuedSession extends SessionInfo {
  token: string;
}

export interface SessionStoreOptions {
  now?: () => number;
  ttlMs?: number;
  cleanupIntervalMs?: number;
}

function hashToken(token: string): string {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

/**
 * In-memory session token store.
 *
 * Security invariants:
 * - Raw bearer tokens are never stored on the server; only their SHA-256
 *   digests are kept in memory so a memory dump or accidental map inspection
 *   cannot reveal active session tokens.
 * - Tokens expire after 12 hours unless renewed by an open WebSocket.
 */
export class SessionStore {
  private readonly sessions = new Map<string, SessionInfo>();
  private readonly now: () => number;
  private readonly ttlMs: number;
  private readonly cleanupTimer: ReturnType<typeof setInterval> | null;

  constructor(options: SessionStoreOptions = {}) {
    this.now = options.now ?? Date.now;
    this.ttlMs = options.ttlMs ?? SESSION_TTL_MS;

    const cleanupIntervalMs =
      options.cleanupIntervalMs ?? DEFAULT_CLEANUP_INTERVAL_MS;
    if (cleanupIntervalMs > 0) {
      this.cleanupTimer = setInterval(() => {
        this.pruneExpired();
      }, cleanupIntervalMs);
      // Allow Node / test runners to exit even if close() was not called.
      this.cleanupTimer.unref();
    } else {
      this.cleanupTimer = null;
    }
  }

  createSession(username: string): IssuedSession {
    const token = crypto.randomBytes(SESSION_TOKEN_BYTES).toString("base64url");
    const expiresAt = this.now() + this.ttlMs;
    const canonical = username.toLowerCase();
    this.sessions.set(hashToken(token), {
      username: canonical,
      expiresAt,
    });
    return { token, username: canonical, expiresAt };
  }

  validateSession(token: string): SessionInfo | null {
    if (typeof token !== "string" || token.length === 0) {
      return null;
    }
    const digest = hashToken(token);
    const entry = this.sessions.get(digest);
    if (!entry) {
      return null;
    }
    if (this.now() >= entry.expiresAt) {
      this.sessions.delete(digest);
      return null;
    }
    return { ...entry };
  }

  /**
   * Extends a valid session's expiry by another 12 hours while the user keeps
   * an authenticated WebSocket open.
   */
  renewSession(token: string): SessionInfo | null {
    if (typeof token !== "string" || token.length === 0) {
      return null;
    }
    const digest = hashToken(token);
    const entry = this.sessions.get(digest);
    if (!entry) {
      return null;
    }
    const current = this.now();
    if (current >= entry.expiresAt) {
      this.sessions.delete(digest);
      return null;
    }
    entry.expiresAt = current + this.ttlMs;
    return { ...entry };
  }

  revokeSession(token: string): boolean {
    if (typeof token !== "string" || token.length === 0) {
      return false;
    }
    return this.sessions.delete(hashToken(token));
  }

  pruneExpired(): number {
    const current = this.now();
    let removed = 0;
    for (const [digest, entry] of this.sessions) {
      if (current >= entry.expiresAt) {
        this.sessions.delete(digest);
        removed += 1;
      }
    }
    return removed;
  }

  get size(): number {
    return this.sessions.size;
  }

  close(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
    }
  }
}
