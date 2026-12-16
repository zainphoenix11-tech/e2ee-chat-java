import {
  base64ToBytes,
  bytesToBase64,
  toBufferBytes,
  utf8ToBytes,
} from "./encoding.ts";

/**
 * Duress (panic wipe) password hashing and constant-time verification.
 *
 * Why PBKDF2-SHA-256 with 310,000 iterations and a random 16-byte salt:
 * - We NEVER store the duress password itself—only its salted PBKDF2-SHA-256
 *   hash in the account's `"meta"` IndexedDB store.
 * - At login, we ALWAYS run BOTH PBKDF2 derivations (`deriveLoginSecret` AND
 *   `deriveDuressHash`, using a dummy salt if no duress password is configured)
 *   so an observer measuring login latency cannot distinguish a normal login
 *   from a duress login or determine whether a duress password is set.
 * - After a duress wipe (`wipeAccountData`), the entire per-account IndexedDB
 *   database (including `"meta"` and this duress hash) is deleted. A subsequent
 *   login attempt with the former duress password therefore goes through the
 *   normal server path and fails with the generic error.
 */

export const DURESS_ITERATIONS = 310_000;
export const DURESS_HASH_BYTES = 32;
export const DURESS_SALT_BYTES = 16;
export const MIN_DURESS_PASSWORD_LENGTH = 10;

// Fixed 16-byte dummy salt used when no duress record exists locally so login
// still performs the second PBKDF2 derivation for uniform timing.
const DUMMY_DURESS_SALT = new Uint8Array(DURESS_SALT_BYTES);

export interface DuressHashRecord {
  saltB64: string;
  hashB64: string;
  iterations: number;
}

/**
 * Generates a fresh 16-byte random salt for PBKDF2 duress password hashing.
 */
export function createDuressSalt(): Uint8Array<ArrayBuffer> {
  const salt = new Uint8Array(DURESS_SALT_BYTES);
  globalThis.crypto.getRandomValues(salt);
  return salt;
}

/**
 * Derives a 32-byte Base64 PBKDF2-SHA-256 hash of `password` using `salt`.
 */
export async function deriveDuressHash(
  password: string,
  salt: Uint8Array,
  iterations: number = DURESS_ITERATIONS,
): Promise<string> {
  const saltBytes = toBufferBytes(salt);
  if (saltBytes.byteLength !== DURESS_SALT_BYTES) {
    throw new Error(`Duress salt must be ${DURESS_SALT_BYTES} bytes.`);
  }
  if (!Number.isInteger(iterations) || iterations <= 0) {
    throw new Error("Duress PBKDF2 iterations must be a positive integer.");
  }

  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    utf8ToBytes(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );

  const derivedBits = await globalThis.crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: saltBytes,
      iterations,
    },
    baseKey,
    DURESS_HASH_BYTES * 8,
  );

  return bytesToBase64(new Uint8Array(derivedBits));
}

/**
 * Creates a salted PBKDF2-SHA-256 hash record suitable for storing in `"meta"`.
 * Rejects passwords shorter than 10 characters.
 */
export async function createDuressHashRecord(
  duressPassword: string,
): Promise<DuressHashRecord> {
  if (duressPassword.length < MIN_DURESS_PASSWORD_LENGTH) {
    throw new Error(
      `Duress password must be at least ${MIN_DURESS_PASSWORD_LENGTH} characters.`,
    );
  }

  const salt = createDuressSalt();
  const hashB64 = await deriveDuressHash(duressPassword, salt, DURESS_ITERATIONS);

  return {
    saltB64: bytesToBase64(salt),
    hashB64,
    iterations: DURESS_ITERATIONS,
  };
}

/**
 * Constant-time byte-array equality check to avoid timing side-channels when
 * comparing derived PBKDF2 hashes.
 */
export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i += 1) {
    const byteA = i < a.length ? a[i] : 0;
    const byteB = i < b.length ? b[i] : 0;
    diff |= byteA ^ byteB;
  }
  return diff === 0;
}

/**
 * Checks whether `password` matches the stored `DuressHashRecord`.
 *
 * Timing guarantee: ALWAYS runs PBKDF2-SHA-256 (310,000 iterations) even if
 * `record` is `null` or malformed, so both login paths take comparable time.
 */
export async function verifyDuressPassword(
  password: string,
  record: DuressHashRecord | null,
): Promise<boolean> {
  if (!record) {
    await deriveDuressHash(password, DUMMY_DURESS_SALT, DURESS_ITERATIONS);
    return false;
  }

  let salt: Uint8Array;
  let expectedHash: Uint8Array;
  let iterations: number;

  try {
    salt = base64ToBytes(record.saltB64);
    expectedHash = base64ToBytes(record.hashB64);
    iterations =
      Number.isInteger(record.iterations) && record.iterations > 0
        ? record.iterations
        : DURESS_ITERATIONS;
    if (
      salt.byteLength !== DURESS_SALT_BYTES ||
      expectedHash.byteLength !== DURESS_HASH_BYTES
    ) {
      await deriveDuressHash(password, DUMMY_DURESS_SALT, DURESS_ITERATIONS);
      return false;
    }
  } catch {
    await deriveDuressHash(password, DUMMY_DURESS_SALT, DURESS_ITERATIONS);
    return false;
  }

  const candidateHashB64 = await deriveDuressHash(password, salt, iterations);
  const candidateHash = base64ToBytes(candidateHashB64);
  return constantTimeEqualBytes(candidateHash, expectedHash);
}
