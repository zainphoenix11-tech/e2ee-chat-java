import type { StoredChatMessage } from "../../storage/index.ts";

/**
 * Self-destructing message utilities and shared expiry sweep (Spec 3.1).
 *
 * Honest security limits:
 * JavaScript strings are immutable and managed by the browser's garbage
 * collector, and DOM/React nodes may retain transient text copies until GC
 * runs. Storing expiring bodies in a `Uint8Array` and calling `.fill(0)` on
 * expiry reduces lifetime in JS-controlled buffers, but cannot guarantee
 * complete RAM erasure, nor can it prevent screenshots or a camera photo of
 * the screen.
 */

export const EPHEMERAL_TIMER_OPTIONS = [
  { label: "Off", ms: 0 },
  { label: "5s", ms: 5_000 },
  { label: "10s", ms: 10_000 },
  { label: "30s", ms: 30_000 },
  { label: "1m", ms: 60_000 },
] as const;

export type EphemeralDurationMs =
  (typeof EPHEMERAL_TIMER_OPTIONS)[number]["ms"];

export const EPHEMERAL_TICK_INTERVAL_MS = 250;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

export interface EphemeralChatMessage extends StoredChatMessage {
  /**
   * Decrypted UTF-8 bytes of a self-destructing message body.
   * Zeroed via `.fill(0)` when the message expires.
   */
  ephemeralBytes?: Uint8Array;
}

/**
 * Wraps a chat message for volatile in-memory state. When `expiresAt` is set,
 * the body is stored in a `Uint8Array` so it can be zeroed with `.fill(0)` at
 * expiry rather than keeping the body string on the message record.
 */
export function createEphemeralMessage(
  message: StoredChatMessage,
): EphemeralChatMessage {
  if (message.expiresAt === undefined || message.expiresAt === null) {
    return { ...message };
  }
  const ephemeralBytes = utf8Encoder.encode(message.text);
  return {
    ...message,
    text: "",
    ephemeralBytes,
  };
}

/**
 * Returns the displayable message text from either an ephemeral byte buffer
 * or a standard persisted message string.
 */
export function getMessageDisplayText(message: EphemeralChatMessage): string {
  if (message.ephemeralBytes) {
    return utf8Decoder.decode(message.ephemeralBytes);
  }
  return message.text;
}

/**
 * Zeroes the underlying `Uint8Array` buffer of an ephemeral message in place.
 */
export function wipeEphemeralMessage(message: EphemeralChatMessage): void {
  if (message.ephemeralBytes) {
    message.ephemeralBytes.fill(0);
  }
  message.text = "";
}

/**
 * Wipes all ephemeral message buffers across a room map (e.g. on logout).
 */
export function wipeAllEphemeralMessages(
  rooms: Record<string, readonly EphemeralChatMessage[]>,
): void {
  for (const list of Object.values(rooms)) {
    for (const msg of list) {
      if (msg.expiresAt !== undefined || msg.ephemeralBytes) {
        wipeEphemeralMessage(msg);
      }
    }
  }
}

/**
 * Returns true if an `expiresAt` timestamp is invalid or has already passed.
 */
export function isMessageExpired(
  expiresAt: number | undefined,
  now: number = Date.now(),
): boolean {
  if (expiresAt === undefined) {
    return false;
  }
  if (typeof expiresAt !== "number" || !Number.isFinite(expiresAt)) {
    return true;
  }
  return expiresAt <= now;
}

/**
 * Removes expired messages from a single room list and zeroes their byte buffers.
 */
export function pruneExpiredMessages(
  messages: readonly EphemeralChatMessage[],
  now: number = Date.now(),
): { remaining: EphemeralChatMessage[]; expiredCount: number } {
  let expiredCount = 0;
  const remaining: EphemeralChatMessage[] = [];

  for (const msg of messages) {
    if (msg.expiresAt !== undefined && isMessageExpired(msg.expiresAt, now)) {
      wipeEphemeralMessage(msg);
      expiredCount += 1;
    } else {
      remaining.push(msg);
    }
  }

  return { remaining, expiredCount };
}

/**
 * Removes expired messages across all rooms and wipes their byte buffers.
 */
export function pruneExpiredMessagesByRoom(
  rooms: Record<string, EphemeralChatMessage[]>,
  now: number = Date.now(),
): {
  next: Record<string, EphemeralChatMessage[]>;
  changed: boolean;
  expiredCount: number;
} {
  let changed = false;
  let totalExpired = 0;
  const next: Record<string, EphemeralChatMessage[]> = {};

  for (const [roomId, list] of Object.entries(rooms)) {
    const { remaining, expiredCount } = pruneExpiredMessages(list, now);
    if (expiredCount > 0) {
      changed = true;
      totalExpired += expiredCount;
      next[roomId] = remaining;
    } else {
      next[roomId] = list;
    }
  }

  return {
    next: changed ? next : rooms,
    changed,
    expiredCount: totalExpired,
  };
}

/**
 * Returns true if any message in any room carries an `expiresAt` timestamp.
 */
export function hasAnyExpiringMessages(
  rooms: Record<string, readonly EphemeralChatMessage[]>,
): boolean {
  for (const list of Object.values(rooms)) {
    for (const msg of list) {
      if (msg.expiresAt !== undefined) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Formats remaining lifetime as a compact countdown label (e.g. `5s`, `1m`).
 */
export function formatRemainingCountdown(
  expiresAt: number,
  now: number = Date.now(),
): string {
  const remainingMs = Math.max(0, expiresAt - now);
  const totalSeconds = Math.ceil(remainingMs / 1000);
  if (totalSeconds >= 60) {
    const minutes = Math.floor(totalSeconds / 60);
    const seconds = totalSeconds % 60;
    return seconds === 0 ? `${minutes}m` : `${minutes}m ${seconds}s`;
  }
  return `${totalSeconds}s`;
}

/**
 * Starts ONE shared interval timer (default 250 ms) that invokes `onTick(now)`
 * on each tick. Returns a cleanup function that stops the interval.
 */
export function startEphemeralSweepTimer(
  onTick: (now: number) => void,
  intervalMs: number = EPHEMERAL_TICK_INTERVAL_MS,
): () => void {
  const handle = globalThis.setInterval(() => {
    onTick(Date.now());
  }, intervalMs);

  return () => {
    globalThis.clearInterval(handle);
  };
}
