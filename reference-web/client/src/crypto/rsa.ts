import { base64ToBytes, bytesToBase64 } from "./encoding.ts";

/**
 * RSA-OAEP 2048-bit (SHA-256) key management and AES key wrapping.
 *
 * Why RSA-OAEP:
 * Asymmetric encryption is too slow and size-limited for bulk chat messages, so
 * we use RSA-OAEP only to wrap (encrypt) each message's random 256-bit AES key
 * individually for every recipient. OAEP (Optimal Asymmetric Encryption Padding)
 * adds randomness and integrity padding that defeats chosen-ciphertext attacks
 * on textbook RSA.
 */

const RSA_ALGORITHM: RsaHashedKeyGenParams = {
  name: "RSA-OAEP",
  modulusLength: 2048,
  // 65537 (0x010001) is the standard Fermat prime exponent: fast and safe.
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
};

const RSA_IMPORT_ALGORITHM: RsaHashedImportParams = {
  name: "RSA-OAEP",
  hash: "SHA-256",
};

/**
 * Generates a non-extractable RSA-OAEP 2048-bit key pair.
 *
 * Why `extractable: false`:
 * The private key can never be exported to JS memory (`exportKey` throws),
 * protecting long-term decryption keys even against accidental leaks.
 */
export async function generateRsaKeyPair(): Promise<CryptoKeyPair> {
  return globalThis.crypto.subtle.generateKey(RSA_ALGORITHM, false, [
    "encrypt",
    "wrapKey",
    "decrypt",
    "unwrapKey",
  ]);
}

/** Exports an RSA-OAEP public key in SPKI format encoded as Base64. */
export async function exportRsaPublicKeySpki(
  publicKey: CryptoKey,
): Promise<string> {
  const spkiBuffer = await globalThis.crypto.subtle.exportKey("spki", publicKey);
  return bytesToBase64(new Uint8Array(spkiBuffer));
}

/**
 * Imports a peer's Base64 SPKI RSA-OAEP public key for encrypting/wrapping AES keys.
 */
export async function importRsaPublicKeySpki(
  spkiB64: string,
): Promise<CryptoKey> {
  const spkiBytes = base64ToBytes(spkiB64);
  return globalThis.crypto.subtle.importKey(
    "spki",
    spkiBytes,
    RSA_IMPORT_ALGORITHM,
    true,
    ["encrypt", "wrapKey"],
  );
}

/**
 * Wraps a raw AES-256-GCM key using a recipient's RSA-OAEP public key.
 * Returns Base64 ciphertext suitable for `WireEnvelope.wrappedKeys[userId]`.
 */
export async function wrapAesKey(
  aesKey: CryptoKey,
  recipientRsaPublicKey: CryptoKey,
): Promise<string> {
  const wrappedBuffer = await globalThis.crypto.subtle.wrapKey(
    "raw",
    aesKey,
    recipientRsaPublicKey,
    { name: "RSA-OAEP" },
  );
  return bytesToBase64(new Uint8Array(wrappedBuffer));
}

/**
 * Unwraps a Base64 RSA-OAEP wrapped AES-256-GCM key using our private RSA key.
 *
 * Why `extractable: false` on the unwrapped AES key:
 * The recipient only needs the session AES key to decrypt `ct` once, so there
 * is no reason to allow exporting its raw bytes.
 */
export async function unwrapAesKey(
  wrappedKeyB64: string,
  myRsaPrivateKey: CryptoKey,
): Promise<CryptoKey> {
  const wrappedBytes = base64ToBytes(wrappedKeyB64);
  return globalThis.crypto.subtle.unwrapKey(
    "raw",
    wrappedBytes,
    myRsaPrivateKey,
    { name: "RSA-OAEP" },
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
}
