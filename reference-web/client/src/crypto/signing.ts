import type { WireEnvelope } from "../net/types.ts";
import { base64ToBytes, bytesToBase64, utf8ToBytes } from "./encoding.ts";

/**
 * ECDSA P-256 (SHA-256) sender authentication and canonical envelope signing.
 *
 * Why ECDSA is required alongside RSA-OAEP:
 * Anyone in a room holds every recipient's public RSA key, so anyone could
 * encrypt a fake payload and stamp another user's `from` ID on the envelope.
 * Signing the canonical envelope fields with a non-extractable ECDSA P-256
 * private key binds the sender's identity (`from`), ciphertext (`ct`), and
 * recipient list (`wrappedKeys`) so neither the relay nor peers can spoof `from`
 * or swap wrapped keys.
 */

const ECDSA_KEYGEN_PARAMS: EcKeyGenParams = {
  name: "ECDSA",
  namedCurve: "P-256",
};

const ECDSA_SIGN_PARAMS: EcdsaParams = {
  name: "ECDSA",
  hash: "SHA-256",
};

/** Envelope fields required to compute the canonical signature payload. */
export type SignableEnvelope = Omit<WireEnvelope, "sig" | "pad"> & {
  sig?: string;
  pad?: string;
};

/**
 * Generates a non-extractable ECDSA P-256 key pair for sender authentication.
 */
export async function generateSigningKeyPair(): Promise<CryptoKeyPair> {
  return globalThis.crypto.subtle.generateKey(ECDSA_KEYGEN_PARAMS, false, [
    "sign",
    "verify",
  ]);
}

/** Exports an ECDSA P-256 public key in SPKI format encoded as Base64. */
export async function exportSigningPublicKeySpki(
  publicKey: CryptoKey,
): Promise<string> {
  const spkiBuffer = await globalThis.crypto.subtle.exportKey("spki", publicKey);
  return bytesToBase64(new Uint8Array(spkiBuffer));
}

/** Imports a peer's Base64 SPKI ECDSA P-256 public key for signature verification. */
export async function importSigningPublicKeySpki(
  spkiB64: string,
): Promise<CryptoKey> {
  const spkiBytes = base64ToBytes(spkiB64);
  return globalThis.crypto.subtle.importKey(
    "spki",
    spkiBytes,
    ECDSA_KEYGEN_PARAMS,
    true,
    ["verify"],
  );
}

/**
 * Builds the deterministic UTF-8 JSON bytes signed by ECDSA P-256 per ARCHITECTURE.md:
 * `[v, type, roomId, from, ts, expiresAt ?? null, iv, ct, sortedWrappedKeysEntries]`
 *
 * Why canonical array serialization:
 * JavaScript object property insertion order can vary across JSON parsers or
 * serializers. Sorting `Object.entries(wrappedKeys)` lexicographically by
 * `userId` ensures sender and receiver hash the exact same byte sequence, and
 * excluding `pad` lets traffic padding be applied without breaking `sig`.
 */
export function canonicalEnvelopeBytes(
  envelope: SignableEnvelope,
): Uint8Array<ArrayBuffer> {
  const sortedWrappedKeysEntries = Object.entries(envelope.wrappedKeys).sort(
    ([userIdA], [userIdB]) =>
      userIdA < userIdB ? -1 : userIdA > userIdB ? 1 : 0,
  );

  const canonicalTuple = [
    envelope.v,
    envelope.type,
    envelope.roomId,
    envelope.from,
    envelope.ts,
    envelope.expiresAt ?? null,
    envelope.iv,
    envelope.ct,
    sortedWrappedKeysEntries,
  ];

  return utf8ToBytes(JSON.stringify(canonicalTuple));
}

/**
 * Signs the canonical envelope representation using the sender's ECDSA P-256
 * private key and returns the Base64-encoded signature.
 */
export async function signEnvelope(
  envelope: SignableEnvelope,
  signingPrivateKey: CryptoKey,
): Promise<string> {
  const data = canonicalEnvelopeBytes(envelope);
  const signatureBuffer = await globalThis.crypto.subtle.sign(
    ECDSA_SIGN_PARAMS,
    signingPrivateKey,
    data,
  );
  return bytesToBase64(new Uint8Array(signatureBuffer));
}

/**
 * Verifies an envelope's `sig` against the expected sender's ECDSA P-256
 * public key.
 *
 * Why this returns `false` instead of throwing:
 * Missing, malformed, or tampered signatures are expected adversarial inputs on
 * an untrusted network and must be dropped cleanly without crashing the UI.
 */
export async function verifyEnvelopeSignature(
  envelope: WireEnvelope,
  senderEcdsaPublicKey: CryptoKey,
): Promise<boolean> {
  if (typeof envelope.sig !== "string" || envelope.sig.length === 0) {
    return false;
  }
  if (
    typeof envelope.wrappedKeys !== "object" ||
    envelope.wrappedKeys === null ||
    Array.isArray(envelope.wrappedKeys)
  ) {
    return false;
  }

  try {
    const signatureBytes = base64ToBytes(envelope.sig);
    const data = canonicalEnvelopeBytes(envelope);
    return await globalThis.crypto.subtle.verify(
      ECDSA_SIGN_PARAMS,
      senderEcdsaPublicKey,
      signatureBytes,
      data,
    );
  } catch {
    return false;
  }
}
