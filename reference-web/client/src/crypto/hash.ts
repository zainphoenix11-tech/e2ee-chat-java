import { toBufferBytes } from "./encoding.ts";

/**
 * Cryptographic hashing and random identifier utilities (Web Crypto API).
 *
 * Why this lives in `client/src/crypto/`:
 * All `crypto.subtle` calls are isolated strictly inside `client/src/crypto/`
 * so feature modules (like zero-knowledge file sharing in `features/files/`)
 * never call Web Crypto primitives directly.
 */

/**
 * Computes the SHA-256 digest of `bytes` and returns a 64-character lowercase
 * hexadecimal string. Used to bind chunked file transfers to their exact
 * plaintext bytes so corruption or tampering is detected after reassembly.
 */
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digestBuffer = await globalThis.crypto.subtle.digest(
    "SHA-256",
    toBufferBytes(bytes),
  );
  const digestBytes = new Uint8Array(digestBuffer);
  let hex = "";
  for (let i = 0; i < digestBytes.length; i += 1) {
    hex += digestBytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Generates a cryptographically random lowercase hex identifier (default 128 bits).
 */
export function randomHexId(byteLength: number = 16): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}
