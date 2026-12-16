/**
 * Encoding helpers bridging JavaScript strings, raw byte buffers (Uint8Array),
 * and Base64 wire fields.
 *
 * Why this module exists:
 * Web Crypto (`crypto.subtle`) operates exclusively on binary buffers, while
 * our JSON WireEnvelope transports strings (`ct`, `iv`, `sig`, `wrappedKeys`).
 * Keeping all encoding logic here avoids subtle `btoa()` Unicode crashes and
 * call-stack overflows from `String.fromCharCode(...bytes)`.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

/**
 * Copies any Uint8Array into a fresh Uint8Array backed by a standard ArrayBuffer.
 * Why: TypeScript's Web Crypto `BufferSource` type distinguishes `ArrayBuffer`
 * from `SharedArrayBuffer` (`ArrayBufferLike`), so normalizing here keeps callers
 * strictly typed without unsafe casts.
 */
export function toBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

/** Encodes a UTF-8 string into raw bytes. */
export function utf8ToBytes(text: string): Uint8Array<ArrayBuffer> {
  return toBufferBytes(textEncoder.encode(text));
}

/** Decodes UTF-8 bytes back into a string; throws if the bytes are invalid UTF-8. */
export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

/**
 * Converts binary bytes to a Base64 string using chunked String.fromCharCode.
 * Why: spreading large Uint8Arrays into `String.fromCharCode(...bytes)` hits
 * the JS engine argument limit and throws a RangeError on larger payloads.
 */
export function bytesToBase64(bytes: Uint8Array): string {
  const CHUNK_SIZE = 0x8000;
  const parts: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += CHUNK_SIZE) {
    const slice = bytes.subarray(offset, offset + CHUNK_SIZE);
    let chunk = "";
    for (let i = 0; i < slice.length; i += 1) {
      chunk += String.fromCharCode(slice[i]);
    }
    parts.push(chunk);
  }
  return btoa(parts.join(""));
}

/**
 * Decodes a Base64 string into a Uint8Array.
 * Throws if the input is not valid Base64.
 */
export function base64ToBytes(base64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Encodes a UTF-8 string to Base64.
 * Why: browser `btoa()` rejects characters above U+00FF (such as emoji or
 * accented text), so we convert to UTF-8 bytes first.
 */
export function utf8ToBase64(text: string): string {
  return bytesToBase64(utf8ToBytes(text));
}

/** Decodes a Base64 string back into UTF-8 text. */
export function base64ToUtf8(base64: string): string {
  return bytesToUtf8(base64ToBytes(base64));
}
