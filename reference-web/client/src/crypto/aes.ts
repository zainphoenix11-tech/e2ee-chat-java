import { toBufferBytes } from "./encoding.ts";

/**
 * AES-256-GCM authenticated symmetric encryption helpers.
 *
 * Why AES-256-GCM:
 * AES-GCM is an AEAD (Authenticated Encryption with Associated Data) cipher:
 * it provides both confidentiality and an authentication tag over the
 * ciphertext, so any bit flip in `ct` or `iv` causes decryption to fail.
 */

export const AES_GCM_IV_BYTES = 12;

/**
 * Generates a fresh random 256-bit AES-GCM key.
 *
 * Why `extractable: true`:
 * `crypto.subtle.wrapKey("raw", aesKey, ...)` requires the symmetric key to be
 * extractable so RSA-OAEP can wrap its raw 32 bytes for each recipient. A fresh
 * key is generated per message and never reused.
 */
export async function generateAesKey(): Promise<CryptoKey> {
  return globalThis.crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
}

/**
 * Generates a fresh 96-bit (12-byte) random IV.
 *
 * Why 12 bytes and never reused:
 * 96 bits is the standard, most efficient IV length for GCM. Reusing an IV
 * with the same AES-GCM key leaks the XOR of plaintexts and breaks GCM's
 * authentication security; pairing a fresh random key per message with a fresh
 * random 12-byte IV avoids collisions.
 */
export function generateIv(): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(AES_GCM_IV_BYTES);
  globalThis.crypto.getRandomValues(iv);
  return iv;
}

/**
 * Encrypts plaintext bytes using AES-256-GCM with a random (or provided) 12-byte IV.
 * Optional `additionalData` (AAD) is authenticated by the GCM tag without being encrypted.
 */
export async function encryptAesGcm(
  plaintext: Uint8Array,
  aesKey: CryptoKey,
  iv: Uint8Array = generateIv(),
  additionalData?: Uint8Array,
): Promise<{ iv: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer> }> {
  const ivBytes = toBufferBytes(iv);
  if (ivBytes.byteLength !== AES_GCM_IV_BYTES) {
    throw new Error(`AES-GCM requires a ${AES_GCM_IV_BYTES}-byte IV.`);
  }

  const algorithm: AesGcmParams =
    additionalData !== undefined
      ? {
          name: "AES-GCM",
          iv: ivBytes,
          additionalData: toBufferBytes(additionalData),
        }
      : { name: "AES-GCM", iv: ivBytes };

  const ciphertextBuffer = await globalThis.crypto.subtle.encrypt(
    algorithm,
    aesKey,
    toBufferBytes(plaintext),
  );

  return {
    iv: ivBytes,
    ciphertext: new Uint8Array(ciphertextBuffer),
  };
}

/**
 * Decrypts AES-256-GCM ciphertext bytes. Throws if the key, IV, optional
 * `additionalData`, or ciphertext authentication tag does not match.
 */
export async function decryptAesGcm(
  ciphertext: Uint8Array,
  aesKey: CryptoKey,
  iv: Uint8Array,
  additionalData?: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const ivBytes = toBufferBytes(iv);
  if (ivBytes.byteLength !== AES_GCM_IV_BYTES) {
    throw new Error(`AES-GCM requires a ${AES_GCM_IV_BYTES}-byte IV.`);
  }

  const algorithm: AesGcmParams =
    additionalData !== undefined
      ? {
          name: "AES-GCM",
          iv: ivBytes,
          additionalData: toBufferBytes(additionalData),
        }
      : { name: "AES-GCM", iv: ivBytes };

  const plaintextBuffer = await globalThis.crypto.subtle.decrypt(
    algorithm,
    aesKey,
    toBufferBytes(ciphertext),
  );

  return new Uint8Array(plaintextBuffer);
}
