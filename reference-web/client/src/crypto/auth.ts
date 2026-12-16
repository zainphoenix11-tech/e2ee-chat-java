import { bytesToBase64, utf8ToBytes } from "./encoding.ts";

/**
 * Blind password login-secret derivation using PBKDF2-SHA-256.
 *
 * Why we derive a login secret instead of sending the user's password:
 * In a zero-knowledge architecture, the server must never see the real
 * password because the same password also derives the client-only AES-GCM
 * vault key. By stretching the password locally with a deterministic domain
 * salt (`"e2ee-auth:" + lowercase(username)`) and sending ONLY this 32-byte
 * derived `loginSecret`, a compromised or curious server never learns the
 * underlying password needed to brute-force or unlock the local vault.
 */

export const LOGIN_SECRET_ITERATIONS = 310_000;
export const LOGIN_SECRET_BYTES = 32;
export const LOGIN_SECRET_SALT_PREFIX = "e2ee-auth:";

/**
 * Derives the 32-byte Base64 login secret from `password` and `username`.
 *
 * Why 310,000 PBKDF2-SHA-256 iterations and lowercase username salt:
 * - 310,000 iterations follows OWASP guidance for PBKDF2-HMAC-SHA-256.
 * - Binding the salt to `"e2ee-auth:" + username.toLowerCase()` prevents two
 *   users with the same password from producing identical login secrets and
 *   matches the server's case-insensitive canonical username rule.
 * - This is the ONLY secret transmitted to the server; the real password is
 *   never sent anywhere.
 */
export async function deriveLoginSecret(
  password: string,
  username: string,
): Promise<string> {
  const canonicalUsername = username.toLowerCase();
  const salt = utf8ToBytes(`${LOGIN_SECRET_SALT_PREFIX}${canonicalUsername}`);

  // Import the password as non-extractable PBKDF2 key material so the raw
  // password bytes stay confined to Web Crypto during stretching.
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
      salt,
      iterations: LOGIN_SECRET_ITERATIONS,
    },
    baseKey,
    LOGIN_SECRET_BYTES * 8,
  );

  return bytesToBase64(new Uint8Array(derivedBits));
}
