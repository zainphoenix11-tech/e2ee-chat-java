import { decryptAesGcm, encryptAesGcm, generateIv } from "./aes.ts";
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  toBufferBytes,
  utf8ToBytes,
} from "./encoding.ts";

/**
 * Client-only encrypted vault key derivation and authenticated record storage.
 *
 * Why this module is domain-separated from `auth.ts`:
 * The server receives `loginSecret` (derived with `"e2ee-auth:" + username`).
 * If the local vault reused the same key or derivation input, a malicious server
 * or network attacker who captured `loginSecret` could decrypt local IndexedDB
 * history. Mixing the UTF-8 label `"vault"` with a random per-device 16-byte
 * salt guarantees the vault key is cryptographically independent of `loginSecret`.
 */

export const VAULT_SALT_BYTES = 16;
export const VAULT_ITERATIONS = 310_000;
export const VAULT_DOMAIN_LABEL = "vault";

export interface EncryptedVaultRecord {
  iv: string;
  ct: string;
}

/**
 * Generates a fresh 16-byte random per-device salt for local vault key derivation.
 */
export function createVaultSalt(): Uint8Array<ArrayBuffer> {
  const salt = new Uint8Array(VAULT_SALT_BYTES);
  globalThis.crypto.getRandomValues(salt);
  return salt;
}

/**
 * Derives a non-extractable AES-256-GCM vault key from `password` and `salt`.
 *
 * Why `extractable: false`:
 * Keeping the vault key non-extractable prevents JS code or accidental logging
 * from exporting its raw key bytes while unlocked in memory.
 */
export async function deriveVaultKey(
  password: string,
  salt: Uint8Array,
): Promise<CryptoKey> {
  if (salt.byteLength === 0) {
    throw new Error("Vault salt must not be empty.");
  }

  // Mix the UTF-8 domain label "vault" with the per-device salt so PBKDF2
  // domain-separates the local vault key from the server login secret.
  const labelBytes = utf8ToBytes(VAULT_DOMAIN_LABEL);
  const saltBytes = toBufferBytes(salt);
  const domainSalt = new Uint8Array(labelBytes.byteLength + saltBytes.byteLength);
  domainSalt.set(labelBytes, 0);
  domainSalt.set(saltBytes, labelBytes.byteLength);

  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    utf8ToBytes(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );

  return globalThis.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: domainSalt,
      iterations: VAULT_ITERATIONS,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Encrypts a JSON-serializable record under `vaultKey` using a fresh 12-byte IV
 * and `recordName` bound as AES-GCM `additionalData`.
 *
 * Why bind `recordName` as AES-GCM additionalData (AAD):
 * Even if an attacker copies or swaps ciphertext blobs between IndexedDB keys
 * (e.g. moving a benign record over `"vault-ok"` or swapping two room logs),
 * GCM tag verification fails because `recordName` does not match.
 */
export async function encryptRecord(
  vaultKey: CryptoKey,
  recordName: string,
  value: unknown,
): Promise<EncryptedVaultRecord> {
  const plaintext = utf8ToBytes(JSON.stringify(value));
  const aad = utf8ToBytes(recordName);
  const iv = generateIv();

  const encrypted = await encryptAesGcm(plaintext, vaultKey, iv, aad);
  return {
    iv: bytesToBase64(encrypted.iv),
    ct: bytesToBase64(encrypted.ciphertext),
  };
}

/**
 * Decrypts and JSON-parses an encrypted vault record.
 *
 * Returns `null` on ANY failure (wrong password/key, moved `recordName`,
 * tampered ciphertext/IV, or malformed data) and never throws to the UI.
 */
export async function decryptRecord<T = unknown>(
  vaultKey: CryptoKey,
  recordName: string,
  blob: unknown,
): Promise<T | null> {
  if (typeof blob !== "object" || blob === null || Array.isArray(blob)) {
    return null;
  }

  const candidate = blob as Record<string, unknown>;
  if (
    typeof candidate.iv !== "string" ||
    typeof candidate.ct !== "string" ||
    candidate.iv.length === 0 ||
    candidate.ct.length === 0
  ) {
    return null;
  }

  try {
    const iv = base64ToBytes(candidate.iv);
    const ct = base64ToBytes(candidate.ct);
    const aad = utf8ToBytes(recordName);
    const plaintext = await decryptAesGcm(ct, vaultKey, iv, aad);
    return JSON.parse(bytesToUtf8(plaintext)) as T;
  } catch {
    return null;
  }
}
