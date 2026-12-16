import crypto from "node:crypto";
import type { AccountRecord } from "./store.js";

/**
 * scrypt parameters specified by the architecture:
 * N=16384, r=8, p=1, keylen=64 with a 16-byte random per-account salt.
 * Even though the client already ran PBKDF2 to derive `loginSecret`, hashing
 * it again on the server prevents an attacker who steals the database from
 * immediately impersonating clients without brute-forcing scrypt first.
 */
export const SCRYPT_N = 16384;
export const SCRYPT_R = 8;
export const SCRYPT_P = 1;
export const SCRYPT_KEYLEN = 64;
export const SALT_BYTES = 16;
export const LOGIN_SECRET_BYTES = 32;

const STANDARD_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

// Precomputed dummy salt/hash used when verifying an unknown username so
// failed lookups spend the same scrypt CPU time as wrong-password lookups.
const DUMMY_SALT = crypto.randomBytes(SALT_BYTES);
const DUMMY_HASH = crypto.scryptSync(
  Buffer.alloc(LOGIN_SECRET_BYTES, 0),
  DUMMY_SALT,
  SCRYPT_KEYLEN,
  { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P },
);

function scryptAsync(secretBytes: Buffer, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      secretBytes,
      salt,
      SCRYPT_KEYLEN,
      { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P },
      (err, derivedKey) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(derivedKey);
      },
    );
  });
}

/**
 * Validates that `value` is canonical standard Base64 representing exactly 32 bytes.
 * Node's `Buffer.from(..., "base64")` silently ignores invalid characters, so we
 * verify both the character set and the round-trip re-encoding.
 */
export function isValidLoginSecret(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 !== 0) {
    return false;
  }
  if (!STANDARD_BASE64_RE.test(value)) {
    return false;
  }
  const decoded = Buffer.from(value, "base64");
  return (
    decoded.length === LOGIN_SECRET_BYTES &&
    decoded.toString("base64") === value
  );
}

/**
 * Generates a fresh 16-byte random salt and hashes the client's 32-byte
 * `loginSecret` with scrypt.
 */
export async function hashLoginSecret(loginSecret: string): Promise<{
  passwordHash: string;
  passwordSalt: string;
}> {
  const salt = crypto.randomBytes(SALT_BYTES);
  const secretBytes = Buffer.from(loginSecret, "base64");
  const derived = await scryptAsync(secretBytes, salt);
  return {
    passwordHash: derived.toString("base64"),
    passwordSalt: salt.toString("base64"),
  };
}

/**
 * Verifies a client's `loginSecret` against a stored account record (or a dummy
 * record when `account === null`).
 *
 * Why dummy verification is required: skipping scrypt on unknown usernames
 * would make non-existent accounts fail in microseconds while existing accounts
 * take tens of milliseconds, letting an attacker enumerate registered usernames
 * by measuring response times.
 */
export async function verifyLoginSecret(
  loginSecret: string,
  account: AccountRecord | null,
): Promise<boolean> {
  const secretBytes = Buffer.from(loginSecret, "base64");
  const salt = account
    ? Buffer.from(account.passwordSalt, "base64")
    : DUMMY_SALT;
  const expected = account
    ? Buffer.from(account.passwordHash, "base64")
    : DUMMY_HASH;

  const derived = await scryptAsync(secretBytes, salt);
  const matches =
    derived.length === expected.length &&
    crypto.timingSafeEqual(derived, expected);

  return account !== null && matches;
}
