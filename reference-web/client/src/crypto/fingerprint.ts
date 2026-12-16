import { utf8ToBytes } from "./encoding.ts";

/**
 * Safety fingerprint computation for out-of-band MITM verification (Spec 3.3).
 *
 * Why sorting is needed:
 * Both participants compute the fingerprint of the exact same conversation from
 * their own side: Alice calls `computeSafetyFingerprint(aliceKeys, bobKeys)`,
 * while Bob calls `computeSafetyFingerprint(bobKeys, aliceKeys)`. If we hashed
 * `(myKeys || peerKeys)` without sorting, Alice and Bob would hash the keys
 * in opposite order and get completely different fingerprints. By canonically
 * sorting the two users' key pairs first, both sides always hash the identical
 * byte sequence regardless of who is "me" and who is "peer".
 *
 * Why 64 bits (16 hex characters) is enough for a human verification code:
 * Comparing a full 256-bit (64 hex character) hash out of band over a phone
 * call or in person is error-prone and impractical, so users skip it. An
 * active MITM attacker trying to substitute a key pair must perform a
 * second-preimage search against the victim's fixed fingerprint: matching 64
 * bits requires ~2^64 hash evaluations (~1.84 x 10^19 operations), which is
 * computationally infeasible during a live session. Adding 6 colors (24 bits)
 * and 6 emoji (36 bits) derived from subsequent SHA-256 bytes makes visual
 * comparison quick while adding even more entropy when compared together.
 */

export interface IdentityPublicKeys {
  rsaSpkiB64: string;
  ecdsaSpkiB64: string;
}

export interface SafetyFingerprint {
  /** First 16 uppercase hex characters of the SHA-256 digest (64 bits). */
  hex: string;
  /** The 16 uppercase hex characters split into 4 groups of 4. */
  groups: string[];
  /** 6 hex color strings selected from a fixed 16-color palette. */
  colors: string[];
  /** 6 emoji selected from a fixed 64-emoji palette. */
  emoji: string[];
}

/** Fixed 16-color high-contrast palette for visual fingerprint blocks (4 bits/block). */
export const FINGERPRINT_COLOR_PALETTE: readonly string[] = [
  "#ef4444", // red
  "#f97316", // orange
  "#f59e0b", // amber
  "#eab308", // yellow
  "#84cc16", // lime
  "#22c55e", // green
  "#10b981", // emerald
  "#14b8a6", // teal
  "#06b6d4", // cyan
  "#0ea5e9", // sky
  "#3b82f6", // blue
  "#6366f1", // indigo
  "#8b5cf6", // violet
  "#a855f7", // purple
  "#ec4899", // pink
  "#f43f5e", // rose
];

/** Fixed 64-emoji palette for human-friendly visual comparison (6 bits/emoji). */
export const FINGERPRINT_EMOJI_PALETTE: readonly string[] = [
  "🐶", "🐱", "🦊", "🐻", "🐼", "🐨", "🦁", "🐯",
  "🐸", "🐵", "🐧", "🦉", "🦅", "🦆", "🐝", "🦋",
  "🐢", "🐙", "🐳", "🐬", "🦈", "🐊", "🦓", "🦒",
  "🌵", "🌲", "🌴", "🌸", "🌻", "🍀", "🍁", "🍄",
  "🍎", "🍊", "🍋", "🍉", "🍇", "🍓", "🍒", "🥑",
  "🍕", "🌮", "🥨", "🍩", "🍪", "☕", "🍵", "🍯",
  "⚽", "🏀", "🎸", "🎹", "🎨", "🎲", "🧩", "🚀",
  "🛸", "⚓", "🧭", "🔑", "🔔", "💎", "🔥", "❄️",
];

function serializeUserKeys(keys: IdentityPublicKeys): string {
  // Base64 SPKI strings only contain [A-Za-z0-9+/=], so `|` cannot appear
  // inside either field and unambiguously separates the two keys.
  return `${keys.rsaSpkiB64}|${keys.ecdsaSpkiB64}`;
}

/**
 * Computes a deterministic safety fingerprint from both users' RSA-OAEP and
 * ECDSA P-256 SPKI public keys using SHA-256.
 */
export async function computeSafetyFingerprint(
  myKeys: IdentityPublicKeys,
  peerKeys: IdentityPublicKeys,
): Promise<SafetyFingerprint> {
  const mySerialized = serializeUserKeys(myKeys);
  const peerSerialized = serializeUserKeys(peerKeys);

  // Use code-unit ordering (`<=`) rather than `localeCompare` so the order is
  // identical across all browser locales and operating systems.
  const canonicalInput =
    mySerialized <= peerSerialized
      ? `${mySerialized}|${peerSerialized}`
      : `${peerSerialized}|${mySerialized}`;

  const digestBuffer = await globalThis.crypto.subtle.digest(
    "SHA-256",
    utf8ToBytes(canonicalInput),
  );
  const hashBytes = new Uint8Array(digestBuffer);

  // Bytes 0..7 (8 bytes = 64 bits) -> 16 uppercase hex chars -> 4 groups of 4.
  let hex = "";
  for (let i = 0; i < 8; i += 1) {
    hex += hashBytes[i].toString(16).padStart(2, "0").toUpperCase();
  }
  const groups = [
    hex.slice(0, 4),
    hex.slice(4, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
  ];

  // Bytes 8..13 (6 independent bytes) -> 6 colors from the 16-color palette.
  const colors: string[] = [];
  for (let i = 0; i < 6; i += 1) {
    const colorIndex = hashBytes[8 + i] & 0x0f;
    colors.push(FINGERPRINT_COLOR_PALETTE[colorIndex]);
  }

  // Bytes 14..19 (6 independent bytes) -> 6 emoji from the 64-emoji palette.
  const emoji: string[] = [];
  for (let i = 0; i < 6; i += 1) {
    const emojiIndex = hashBytes[14 + i] & 0x3f;
    emoji.push(FINGERPRINT_EMOJI_PALETTE[emojiIndex]);
  }

  return { hex, groups, colors, emoji };
}
