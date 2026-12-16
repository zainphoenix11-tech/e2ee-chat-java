import {
  AES_GCM_IV_BYTES,
  decryptAesGcm,
  encryptAesGcm,
  generateAesKey,
  generateIv,
} from "./aes.ts";
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  utf8ToBytes,
} from "./encoding.ts";
import { combine, split } from "./shamir.ts";

/**
 * Shamir-protected Group Vault helpers.
 *
 * How it works:
 * 1. `createVault(plaintextText, n, k)`:
 *    - Generates a random 16-byte `vaultId` and a random 256-bit AES-GCM key.
 *    - Encrypts `plaintextText` with AES-256-GCM (binding `vaultId` as AAD so
 *      tampering with `vaultId` also invalidates the GCM authentication tag).
 *    - Exports the 32-byte AES key and splits it into `n` Shamir shares with
 *      threshold `k` (`2 <= k <= n <= 6`).
 *    - Packs `iv (12 bytes) + vaultId (16 bytes) + ciphertext` into a single
 *      Base64 `vaultBlob`.
 *
 * 2. `openVault(vaultBlob, shares)`:
 *    - Unpacks `iv`, `vaultId`, and `ciphertext` from `vaultBlob`.
 *    - Combines `shares` via Shamir Lagrange interpolation to recover the 32-byte
 *      AES key, imports it, and decrypts `ciphertext` with `vaultId` as AAD.
 *    - Returns the decrypted text, or `null` if shares are insufficient, wrong,
 *      or tampered (never throws to the UI).
 */

export const VAULT_ID_BYTES = 16;
const AES_256_KEY_BYTES = 32;
const AES_GCM_TAG_MIN_BYTES = 16;
const MIN_VAULT_BLOB_BYTES =
  AES_GCM_IV_BYTES + VAULT_ID_BYTES + AES_GCM_TAG_MIN_BYTES;

export interface CreatedGroupVault {
  vaultId: string;
  vaultBlob: string;
  shares: string[];
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Creates an AES-256-GCM encrypted vault blob whose 32-byte key is split into
 * `n` Shamir shares requiring `k` shares to unlock (`2 <= k <= n <= 6`).
 */
export async function createVault(
  plaintextText: string,
  n: number,
  k: number,
): Promise<CreatedGroupVault> {
  if (typeof plaintextText !== "string") {
    throw new Error("Vault plaintext must be a string.");
  }

  const vaultIdBytes = new Uint8Array(VAULT_ID_BYTES);
  globalThis.crypto.getRandomValues(vaultIdBytes);
  const vaultId = bytesToHex(vaultIdBytes);

  const aesKey = await generateAesKey();
  const iv = generateIv();
  const plaintextBytes = utf8ToBytes(plaintextText);

  const { ciphertext } = await encryptAesGcm(
    plaintextBytes,
    aesKey,
    iv,
    vaultIdBytes,
  );

  const rawKeyBuffer = await globalThis.crypto.subtle.exportKey("raw", aesKey);
  const rawKeyBytes = new Uint8Array(rawKeyBuffer);

  let shares: string[];
  try {
    shares = split(rawKeyBytes, n, k);
  } finally {
    rawKeyBytes.fill(0);
  }

  // Pack [iv (12B) | vaultId (16B) | ciphertext (>=16B)] -> Base64.
  const packed = new Uint8Array(
    iv.byteLength + vaultIdBytes.byteLength + ciphertext.byteLength,
  );
  packed.set(iv, 0);
  packed.set(vaultIdBytes, iv.byteLength);
  packed.set(ciphertext, iv.byteLength + vaultIdBytes.byteLength);

  return {
    vaultId,
    vaultBlob: bytesToBase64(packed),
    shares,
  };
}

/**
 * Extracts the hex `vaultId` embedded in a `vaultBlob`, or `null` if invalid.
 */
export function extractVaultIdFromBlob(vaultBlob: string): string | null {
  try {
    const packed = base64ToBytes(vaultBlob.trim());
    if (packed.byteLength < MIN_VAULT_BLOB_BYTES) {
      return null;
    }
    const vaultIdBytes = packed.subarray(
      AES_GCM_IV_BYTES,
      AES_GCM_IV_BYTES + VAULT_ID_BYTES,
    );
    return bytesToHex(vaultIdBytes);
  } catch {
    return null;
  }
}

/**
 * Attempts to reconstruct the AES-256-GCM key from `shares` and decrypt
 * `vaultBlob`. Returns the plaintext string on success, or `null` if the
 * blob is malformed/tampered or the shares are insufficient/wrong. Never throws.
 */
export async function openVault(
  vaultBlob: string,
  shares: readonly string[],
): Promise<string | null> {
  if (typeof vaultBlob !== "string" || !Array.isArray(shares)) {
    return null;
  }

  let recoveredKeyBytes: Uint8Array<ArrayBuffer> | null = null;
  try {
    const packed = base64ToBytes(vaultBlob.trim());
    if (packed.byteLength < MIN_VAULT_BLOB_BYTES) {
      return null;
    }

    const iv = packed.subarray(0, AES_GCM_IV_BYTES);
    const vaultIdBytes = packed.subarray(
      AES_GCM_IV_BYTES,
      AES_GCM_IV_BYTES + VAULT_ID_BYTES,
    );
    const ciphertext = packed.subarray(AES_GCM_IV_BYTES + VAULT_ID_BYTES);

    recoveredKeyBytes = combine(shares);
    if (recoveredKeyBytes.byteLength !== AES_256_KEY_BYTES) {
      return null;
    }

    const aesKey = await globalThis.crypto.subtle.importKey(
      "raw",
      recoveredKeyBytes,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );

    const plaintextBytes = await decryptAesGcm(
      ciphertext,
      aesKey,
      iv,
      vaultIdBytes,
    );
    return bytesToUtf8(plaintextBytes);
  } catch {
    return null;
  } finally {
    if (recoveredKeyBytes) {
      recoveredKeyBytes.fill(0);
    }
  }
}
