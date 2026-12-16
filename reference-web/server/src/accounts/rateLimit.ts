export const MAX_LOGIN_FAILURES = 5;
export const LOGIN_LOCK_MS = 5 * 60 * 1000; // 5 minutes
export const MAX_REGISTRATIONS_PER_HOUR = 10;
export const REGISTER_WINDOW_MS = 60 * 60 * 1000; // 1 hour

interface LoginAttemptState {
  failures: number;
  lockedUntil: number | null;
}

export interface RateLimitDecision {
  allowed: boolean;
  retryAfterMs?: number;
}

export interface RateLimiterOptions {
  now?: () => number;
}

/**
 * In-memory rate limiter for authentication endpoints.
 *
 * - Login failures are tracked per (lowercase username, IP) pair so an attacker
 *   cannot lock out every user globally by guessing from one IP, and cannot
 *   brute-force a single user from one IP past 5 attempts per 5 minutes.
 * - Registrations are capped at 10 per IP per hour to limit account spam and
 *   username-availability probing.
 * - The clock is injectable so tests can verify lockouts and expirations
 *   deterministically without sleeping.
 */
export class AuthRateLimiter {
  private readonly now: () => number;
  private readonly loginStates = new Map<string, LoginAttemptState>();
  private readonly registrationHistory = new Map<string, number[]>();

  constructor(options: RateLimiterOptions = {}) {
    this.now = options.now ?? Date.now;
  }

  private loginKey(username: string, ip: string): string {
    return `${username.toLowerCase()}\0${ip}`;
  }

  checkLoginAllowed(username: string, ip: string): RateLimitDecision {
    const key = this.loginKey(username, ip);
    const state = this.loginStates.get(key);
    if (!state || state.lockedUntil === null) {
      return { allowed: true };
    }

    const current = this.now();
    if (current < state.lockedUntil) {
      return { allowed: false, retryAfterMs: state.lockedUntil - current };
    }

    // Lockout period has elapsed; clear stale state so the user gets a fresh budget.
    this.loginStates.delete(key);
    return { allowed: true };
  }

  recordLoginFailure(username: string, ip: string): void {
    const key = this.loginKey(username, ip);
    const current = this.now();
    let state = this.loginStates.get(key);

    if (state && state.lockedUntil !== null && current >= state.lockedUntil) {
      state = undefined;
    }

    if (!state) {
      state = { failures: 0, lockedUntil: null };
      this.loginStates.set(key, state);
    }

    state.failures += 1;
    if (state.failures >= MAX_LOGIN_FAILURES) {
      state.lockedUntil = current + LOGIN_LOCK_MS;
    }
  }

  resetLoginFailures(username: string, ip: string): void {
    this.loginStates.delete(this.loginKey(username, ip));
  }

  /**
   * Checks whether `ip` is under the 10-per-hour registration cap and records
   * the registration attempt if allowed. Recording all attempts (including
   * duplicate 409 probes) prevents unlimited username-enumeration loops.
   */
  consumeRegistrationAttempt(ip: string): RateLimitDecision {
    const current = this.now();
    const cutoff = current - REGISTER_WINDOW_MS;
    const recent = (this.registrationHistory.get(ip) ?? []).filter(
      (ts) => ts > cutoff,
    );

    if (recent.length >= MAX_REGISTRATIONS_PER_HOUR) {
      this.registrationHistory.set(ip, recent);
      const oldest = recent[0];
      return {
        allowed: false,
        retryAfterMs: Math.max(1, oldest + REGISTER_WINDOW_MS - current),
      };
    }

    recent.push(current);
    this.registrationHistory.set(ip, recent);
    return { allowed: true };
  }
}
