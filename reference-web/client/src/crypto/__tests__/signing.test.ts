import { describe, expect, it } from "vitest";
import type { WireEnvelope } from "../../net/types.ts";
import {
  canonicalEnvelopeBytes,
  exportSigningPublicKeySpki,
  generateSigningKeyPair,
  importSigningPublicKeySpki,
  signEnvelope,
  verifyEnvelopeSignature,
  type SignableEnvelope,
} from "../signing.ts";

describe("crypto/signing", () => {
  it("generates non-extractable ECDSA P-256 signing key pairs", async () => {
    const pair = await generateSigningKeyPair();
    expect(pair.privateKey.extractable).toBe(false);
    expect(pair.privateKey.algorithm.name).toBe("ECDSA");
    await expect(
      globalThis.crypto.subtle.exportKey("pkcs8", pair.privateKey),
    ).rejects.toThrow();
  });

  it("produces identical canonical serialization and valid signatures regardless of wrappedKeys key order", async () => {
    const aliceKeys = await generateSigningKeyPair();
    const spki = await exportSigningPublicKeySpki(aliceKeys.publicKey);
    const importedPub = await importSigningPublicKeySpki(spki);

    const baseEnvelopeA: SignableEnvelope = {
      v: 1,
      type: "text",
      roomId: "room-1",
      from: "alice",
      ts: 1_700_000_000_000,
      iv: "AAAAAAAAAAAAAAAA",
      ct: "BBBBBBBB",
      wrappedKeys: {
        carol: "wrap-carol",
        alice: "wrap-alice",
        bob: "wrap-bob",
      },
    };

    const baseEnvelopeB: SignableEnvelope = {
      ...baseEnvelopeA,
      wrappedKeys: {
        bob: "wrap-bob",
        carol: "wrap-carol",
        alice: "wrap-alice",
      },
    };

    expect(canonicalEnvelopeBytes(baseEnvelopeA)).toEqual(
      canonicalEnvelopeBytes(baseEnvelopeB),
    );

    const sig = await signEnvelope(baseEnvelopeA, aliceKeys.privateKey);
    const receivedReordered: WireEnvelope = {
      ...baseEnvelopeB,
      sig,
      // Padding is excluded from the canonical signature.
      pad: "AAAA",
    };

    expect(await verifyEnvelopeSignature(receivedReordered, importedPub)).toBe(
      true,
    );
  });

  it("returns false for missing, malformed, or tampered signatures", async () => {
    const aliceKeys = await generateSigningKeyPair();
    const base: SignableEnvelope = {
      v: 1,
      type: "text",
      roomId: "room-1",
      from: "alice",
      ts: 1_700_000_000_000,
      iv: "AAAAAAAAAAAAAAAA",
      ct: "BBBBBBBB",
      wrappedKeys: { bob: "wrap-bob" },
    };
    const sig = await signEnvelope(base, aliceKeys.privateKey);

    expect(
      await verifyEnvelopeSignature({ ...base, sig: "" }, aliceKeys.publicKey),
    ).toBe(false);
    expect(
      await verifyEnvelopeSignature(
        { ...base, sig: "not-valid-base64!!!" },
        aliceKeys.publicKey,
      ),
    ).toBe(false);
    expect(
      await verifyEnvelopeSignature(
        { ...base, from: "mallory", sig },
        aliceKeys.publicKey,
      ),
    ).toBe(false);
  });
});
