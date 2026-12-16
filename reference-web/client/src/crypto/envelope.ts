import type { EnvelopeType, WireEnvelope } from "../net/types.ts";
import { decryptAesGcm, encryptAesGcm, generateAesKey } from "./aes.ts";
import {
  base64ToBytes,
  base64ToUtf8,
  bytesToBase64,
  bytesToUtf8,
  utf8ToBase64,
  utf8ToBytes,
} from "./encoding.ts";
import { importRsaPublicKeySpki, unwrapAesKey, wrapAesKey } from "./rsa.ts";
import {
  importSigningPublicKeySpki,
  signEnvelope,
  verifyEnvelopeSignature,
  type SignableEnvelope,
} from "./signing.ts";

/**
 * High-level WireEnvelope builders and hybrid encryption/decryption orchestration.
 *
 * Why this module exists:
 * Callers in `state/` and UI components should never assemble raw cryptographic
 * primitives or risk checking decryption before signature verification. This
 * module enforces the exact protocol order from ARCHITECTURE.md:
 *   Encrypt: random AES key -> AES-GCM ct -> RSA-OAEP wrappedKeys -> ECDSA sig
 *   Open:    verify ECDSA sig FIRST -> unwrap AES key -> AES-GCM decrypt ct
 */

export interface HelloPayload {
  displayName: string;
  rsaPublicKeySpki: string;
  ecdsaPublicKeySpki: string;
}

export interface TextPayload {
  text: string;
  replyTo?: string;
  codeLanguage?: string;
}

export interface VerifiedHello extends HelloPayload {
  rsaPublicKey: CryptoKey;
  ecdsaPublicKey: CryptoKey;
}

export interface BuildHelloParams {
  roomId: string;
  from: string;
  displayName: string;
  rsaPublicKeySpki: string;
  ecdsaPublicKeySpki: string;
  signingPrivateKey: CryptoKey;
  ts?: number;
}

export interface EncryptEnvelopeOptions {
  roomId: string;
  from: string;
  ts?: number;
  expiresAt?: number;
}

/**
 * Builds a signed `"hello"` WireEnvelope announcing both public keys in `ct`.
 * Per ARCHITECTURE.md, `"hello"` has `iv: ""` and `wrappedKeys: {}`.
 */
export async function buildHello(
  params: BuildHelloParams,
): Promise<WireEnvelope> {
  const payload: HelloPayload = {
    displayName: params.displayName,
    rsaPublicKeySpki: params.rsaPublicKeySpki,
    ecdsaPublicKeySpki: params.ecdsaPublicKeySpki,
  };

  const unsigned: SignableEnvelope = {
    v: 1,
    type: "hello",
    roomId: params.roomId,
    from: params.from,
    ts: params.ts ?? Date.now(),
    iv: "",
    ct: utf8ToBase64(JSON.stringify(payload)),
    wrappedKeys: {},
  };

  const sig = await signEnvelope(unsigned, params.signingPrivateKey);
  return { ...unsigned, sig };
}

/**
 * Parses and verifies an incoming `"hello"` envelope.
 *
 * Why we verify the self-signature using the ECDSA key inside `ct`:
 * A `"hello"` introduces a peer's keys for the first time, so verifying `sig`
 * against the announced `ecdsaPublicKeySpki` proves the sender actually holds
 * the matching private signing key and protects the announcement against wire
 * tampering (though a malicious relay could still substitute both keys + sig,
 * which out-of-band fingerprint checks and key-change alerts detect).
 *
 * Returns `null` if the envelope is malformed or fails signature verification.
 */
export async function parseAndVerifyHello(
  envelope: WireEnvelope,
): Promise<VerifiedHello | null> {
  if (
    envelope.v !== 1 ||
    envelope.type !== "hello" ||
    envelope.iv !== "" ||
    typeof envelope.ct !== "string" ||
    envelope.ct.length === 0 ||
    typeof envelope.sig !== "string" ||
    envelope.sig.length === 0 ||
    typeof envelope.wrappedKeys !== "object" ||
    envelope.wrappedKeys === null ||
    Array.isArray(envelope.wrappedKeys) ||
    Object.keys(envelope.wrappedKeys).length !== 0
  ) {
    return null;
  }

  try {
    const decoded = JSON.parse(base64ToUtf8(envelope.ct)) as Partial<HelloPayload>;
    if (
      typeof decoded !== "object" ||
      decoded === null ||
      typeof decoded.displayName !== "string" ||
      decoded.displayName.length === 0 ||
      typeof decoded.rsaPublicKeySpki !== "string" ||
      decoded.rsaPublicKeySpki.length === 0 ||
      typeof decoded.ecdsaPublicKeySpki !== "string" ||
      decoded.ecdsaPublicKeySpki.length === 0
    ) {
      return null;
    }

    const ecdsaPublicKey = await importSigningPublicKeySpki(
      decoded.ecdsaPublicKeySpki,
    );
    const sigValid = await verifyEnvelopeSignature(envelope, ecdsaPublicKey);
    if (!sigValid) {
      return null;
    }

    const rsaPublicKey = await importRsaPublicKeySpki(decoded.rsaPublicKeySpki);

    return {
      displayName: decoded.displayName,
      rsaPublicKeySpki: decoded.rsaPublicKeySpki,
      ecdsaPublicKeySpki: decoded.ecdsaPublicKeySpki,
      rsaPublicKey,
      ecdsaPublicKey,
    };
  } catch {
    return null;
  }
}

/**
 * Encrypts a JSON payload for all specified recipients using hybrid encryption
 * (fresh AES-256-GCM key + 12-byte IV + per-recipient RSA-OAEP key wrapping)
 * and signs the canonical WireEnvelope with `mySigningKey`.
 */
export async function encryptForRecipients(
  payload: unknown,
  type: Exclude<EnvelopeType, "hello">,
  recipientRsaPublicKeys: Record<string, CryptoKey>,
  mySigningKey: CryptoKey,
  options: EncryptEnvelopeOptions,
): Promise<WireEnvelope> {
  const aesKey = await generateAesKey();
  const plaintextBytes = utf8ToBytes(JSON.stringify(payload));
  const { iv, ciphertext } = await encryptAesGcm(plaintextBytes, aesKey);

  const wrappedKeys: Record<string, string> = {};
  const entries = Object.entries(recipientRsaPublicKeys);
  const wrappedEntries = await Promise.all(
    entries.map(async ([userId, rsaPublicKey]) => {
      const wrapped = await wrapAesKey(aesKey, rsaPublicKey);
      return [userId, wrapped] as const;
    }),
  );

  for (const [userId, wrapped] of wrappedEntries) {
    wrappedKeys[userId] = wrapped;
  }

  const unsigned: SignableEnvelope = {
    v: 1,
    type,
    roomId: options.roomId,
    from: options.from,
    ts: options.ts ?? Date.now(),
    ...(options.expiresAt !== undefined ? { expiresAt: options.expiresAt } : {}),
    iv: bytesToBase64(iv),
    ct: bytesToBase64(ciphertext),
    wrappedKeys,
  };

  const sig = await signEnvelope(unsigned, mySigningKey);
  return { ...unsigned, sig };
}

/**
 * Verifies and decrypts an incoming encrypted WireEnvelope for `myUserId`.
 *
 * Security invariant:
 * 1. Verify `sig` FIRST using `senderEcdsaPublicKey`. Any missing or invalid
 *    signature drops the envelope immediately before touching RSA or AES.
 * 2. Look up `wrappedKeys[myUserId]` safely via `Object.hasOwn`.
 * 3. Unwrap the AES key with `myRsaPrivateKey`, decrypt `ct` with `iv`, and
 *    parse the JSON payload.
 *
 * Never throws to the UI: any wrong key, missing wrapped key, or tampered field
 * returns `null`.
 */
export async function openEnvelope<T = unknown>(
  envelope: WireEnvelope,
  senderEcdsaPublicKey: CryptoKey,
  myRsaPrivateKey: CryptoKey,
  myUserId: string,
): Promise<T | null> {
  if (
    typeof envelope !== "object" ||
    envelope === null ||
    envelope.v !== 1 ||
    envelope.type === "hello" ||
    typeof envelope.iv !== "string" ||
    envelope.iv.length === 0 ||
    typeof envelope.ct !== "string" ||
    envelope.ct.length === 0 ||
    typeof envelope.sig !== "string" ||
    envelope.sig.length === 0 ||
    typeof envelope.wrappedKeys !== "object" ||
    envelope.wrappedKeys === null ||
    Array.isArray(envelope.wrappedKeys)
  ) {
    return null;
  }

  // Step 1: Authenticate the sender and envelope metadata BEFORE decrypting.
  const sigValid = await verifyEnvelopeSignature(envelope, senderEcdsaPublicKey);
  if (!sigValid) {
    return null;
  }

  // Step 2: Locate this client's wrapped AES key without prototype-chain lookup.
  if (!Object.hasOwn(envelope.wrappedKeys, myUserId)) {
    return null;
  }
  const wrappedKeyB64 = envelope.wrappedKeys[myUserId];
  if (typeof wrappedKeyB64 !== "string" || wrappedKeyB64.length === 0) {
    return null;
  }

  // Step 3: Unwrap the AES key and decrypt the payload; fail safely with null.
  try {
    const aesKey = await unwrapAesKey(wrappedKeyB64, myRsaPrivateKey);
    const ivBytes = base64ToBytes(envelope.iv);
    const ctBytes = base64ToBytes(envelope.ct);
    const plaintextBytes = await decryptAesGcm(ctBytes, aesKey, ivBytes);
    try {
      const jsonText = bytesToUtf8(plaintextBytes);
      return JSON.parse(jsonText) as T;
    } finally {
      // Zero decrypted plaintext bytes for ephemeral messages when done.
      // Note: JS strings/GC copies cannot be guaranteed to be wiped from RAM.
      if (envelope.expiresAt !== undefined) {
        plaintextBytes.fill(0);
      }
    }
  } catch {
    return null;
  }
}
