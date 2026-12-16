import { describe, expect, it } from "vitest";
import {
  computeSafetyFingerprint,
  exportRsaPublicKeySpki,
  exportSigningPublicKeySpki,
  FINGERPRINT_COLOR_PALETTE,
  FINGERPRINT_EMOJI_PALETTE,
  generateRsaKeyPair,
  generateSigningKeyPair,
  type IdentityPublicKeys,
} from "../index.ts";

async function createIdentityKeys(): Promise<IdentityPublicKeys> {
  const [rsa, ecdsa] = await Promise.all([
    generateRsaKeyPair(),
    generateSigningKeyPair(),
  ]);
  const [rsaSpkiB64, ecdsaSpkiB64] = await Promise.all([
    exportRsaPublicKeySpki(rsa.publicKey),
    exportSigningPublicKeySpki(ecdsa.publicKey),
  ]);
  return { rsaSpkiB64, ecdsaSpkiB64 };
}

describe("crypto/fingerprint", () => {
  it("has valid fixed palettes of 16 unique hex colors and 64 unique emoji", () => {
    expect(FINGERPRINT_COLOR_PALETTE).toHaveLength(16);
    expect(new Set(FINGERPRINT_COLOR_PALETTE).size).toBe(16);
    for (const color of FINGERPRINT_COLOR_PALETTE) {
      expect(color).toMatch(/^#[0-9a-f]{6}$/i);
    }

    expect(FINGERPRINT_EMOJI_PALETTE).toHaveLength(64);
    expect(new Set(FINGERPRINT_EMOJI_PALETTE).size).toBe(64);
  });

  it("produces expected format (16 uppercase hex chars in 4 groups of 4, 6 colors, 6 emoji)", async () => {
    const alice = await createIdentityKeys();
    const bob = await createIdentityKeys();

    const fp = await computeSafetyFingerprint(alice, bob);

    expect(fp.hex).toMatch(/^[0-9A-F]{16}$/);
    expect(fp.groups).toHaveLength(4);
    for (const group of fp.groups) {
      expect(group).toMatch(/^[0-9A-F]{4}$/);
    }
    expect(fp.groups.join("")).toBe(fp.hex);

    expect(fp.colors).toHaveLength(6);
    for (const color of fp.colors) {
      expect(FINGERPRINT_COLOR_PALETTE).toContain(color);
    }

    expect(fp.emoji).toHaveLength(6);
    for (const item of fp.emoji) {
      expect(FINGERPRINT_EMOJI_PALETTE).toContain(item);
    }
  });

  it("is deterministic and stable across repeated calls", async () => {
    const alice = await createIdentityKeys();
    const bob = await createIdentityKeys();

    const fp1 = await computeSafetyFingerprint(alice, bob);
    const fp2 = await computeSafetyFingerprint(alice, bob);

    expect(fp1).toEqual(fp2);
  });

  it("produces identical output regardless of which side is 'me'", async () => {
    const alice = await createIdentityKeys();
    const bob = await createIdentityKeys();

    const alicePerspective = await computeSafetyFingerprint(alice, bob);
    const bobPerspective = await computeSafetyFingerprint(bob, alice);

    expect(alicePerspective).toEqual(bobPerspective);
  });

  it("changes if either user's RSA or ECDSA public key changes", async () => {
    const alice = await createIdentityKeys();
    const bob = await createIdentityKeys();
    const charlie = await createIdentityKeys();

    const base = await computeSafetyFingerprint(alice, bob);

    const diffAliceRsa = await computeSafetyFingerprint(
      { ...alice, rsaSpkiB64: charlie.rsaSpkiB64 },
      bob,
    );
    const diffAliceEcdsa = await computeSafetyFingerprint(
      { ...alice, ecdsaSpkiB64: charlie.ecdsaSpkiB64 },
      bob,
    );
    const diffBobRsa = await computeSafetyFingerprint(alice, {
      ...bob,
      rsaSpkiB64: charlie.rsaSpkiB64,
    });
    const diffBobEcdsa = await computeSafetyFingerprint(alice, {
      ...bob,
      ecdsaSpkiB64: charlie.ecdsaSpkiB64,
    });

    expect(diffAliceRsa.hex).not.toBe(base.hex);
    expect(diffAliceEcdsa.hex).not.toBe(base.hex);
    expect(diffBobRsa.hex).not.toBe(base.hex);
    expect(diffBobEcdsa.hex).not.toBe(base.hex);
  });
});
