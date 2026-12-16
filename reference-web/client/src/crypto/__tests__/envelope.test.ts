import { describe, expect, it } from "vitest";
import type { WireEnvelope } from "../../net/types.ts";
import { base64ToBytes, bytesToBase64 } from "../encoding.ts";
import {
  buildHello,
  encryptForRecipients,
  openEnvelope,
  parseAndVerifyHello,
  type TextPayload,
} from "../envelope.ts";
import { exportRsaPublicKeySpki, generateRsaKeyPair } from "../rsa.ts";
import {
  exportSigningPublicKeySpki,
  generateSigningKeyPair,
} from "../signing.ts";

async function createActor(userId: string) {
  const [rsa, signing] = await Promise.all([
    generateRsaKeyPair(),
    generateSigningKeyPair(),
  ]);
  const [rsaSpki, signingSpki] = await Promise.all([
    exportRsaPublicKeySpki(rsa.publicKey),
    exportSigningPublicKeySpki(signing.publicKey),
  ]);
  return { userId, rsa, signing, rsaSpki, signingSpki };
}

function flipFirstByteBase64(b64: string): string {
  const bytes = base64ToBytes(b64);
  bytes[0] ^= 0xff;
  return bytesToBase64(bytes);
}

describe("crypto/envelope", () => {
  it("builds and verifies signed hello envelopes", async () => {
    const alice = await createActor("alice");
    const hello = await buildHello({
      roomId: "room-1",
      from: "alice",
      displayName: "alice",
      rsaPublicKeySpki: alice.rsaSpki,
      ecdsaPublicKeySpki: alice.signingSpki,
      signingPrivateKey: alice.signing.privateKey,
    });

    expect(hello.iv).toBe("");
    expect(hello.wrappedKeys).toEqual({});

    const parsed = await parseAndVerifyHello(hello);
    expect(parsed).not.toBeNull();
    expect(parsed?.displayName).toBe("alice");
    expect(parsed?.rsaPublicKeySpki).toBe(alice.rsaSpki);
    expect(parsed?.ecdsaPublicKeySpki).toBe(alice.signingSpki);

    const tamperedHello: WireEnvelope = { ...hello, from: "mallory" };
    expect(await parseAndVerifyHello(tamperedHello)).toBeNull();
  });

  it("encrypts and decrypts a 1:1 message round trip", async () => {
    const alice = await createActor("alice");
    const bob = await createActor("bob");

    const envelope = await encryptForRecipients(
      { text: "Hi Bob, strictly private." },
      "text",
      { bob: bob.rsa.publicKey },
      alice.signing.privateKey,
      { roomId: "room-1", from: "alice" },
    );

    const opened = await openEnvelope<TextPayload>(
      envelope,
      alice.signing.publicKey,
      bob.rsa.privateKey,
      "bob",
    );
    expect(opened).toEqual({ text: "Hi Bob, strictly private." });
  });

  it("encrypts and decrypts a 3-person group message and blocks a fourth user without a wrapped key", async () => {
    const alice = await createActor("alice");
    const bob = await createActor("bob");
    const carol = await createActor("carol");
    const dave = await createActor("dave");

    const envelope = await encryptForRecipients(
      { text: "Group secret" },
      "text",
      {
        alice: alice.rsa.publicKey,
        bob: bob.rsa.publicKey,
        carol: carol.rsa.publicKey,
      },
      alice.signing.privateKey,
      { roomId: "group-room", from: "alice" },
    );

    expect(
      await openEnvelope<TextPayload>(
        envelope,
        alice.signing.publicKey,
        alice.rsa.privateKey,
        "alice",
      ),
    ).toEqual({ text: "Group secret" });

    expect(
      await openEnvelope<TextPayload>(
        envelope,
        alice.signing.publicKey,
        bob.rsa.privateKey,
        "bob",
      ),
    ).toEqual({ text: "Group secret" });

    expect(
      await openEnvelope<TextPayload>(
        envelope,
        alice.signing.publicKey,
        carol.rsa.privateKey,
        "carol",
      ),
    ).toEqual({ text: "Group secret" });

    expect(
      await openEnvelope<TextPayload>(
        envelope,
        alice.signing.publicKey,
        dave.rsa.privateKey,
        "dave",
      ),
    ).toBeNull();
  });

  it("rejects tampered ct, iv, or wrappedKeys entries safely with null", async () => {
    const alice = await createActor("alice");
    const bob = await createActor("bob");

    const envelope = await encryptForRecipients(
      { text: "Integrity matters" },
      "text",
      { bob: bob.rsa.publicKey },
      alice.signing.privateKey,
      { roomId: "room-1", from: "alice" },
    );

    const tamperedCt: WireEnvelope = {
      ...envelope,
      ct: flipFirstByteBase64(envelope.ct),
    };
    expect(
      await openEnvelope(
        tamperedCt,
        alice.signing.publicKey,
        bob.rsa.privateKey,
        "bob",
      ),
    ).toBeNull();

    const tamperedIv: WireEnvelope = {
      ...envelope,
      iv: flipFirstByteBase64(envelope.iv),
    };
    expect(
      await openEnvelope(
        tamperedIv,
        alice.signing.publicKey,
        bob.rsa.privateKey,
        "bob",
      ),
    ).toBeNull();

    const tamperedWrappedKeys: WireEnvelope = {
      ...envelope,
      wrappedKeys: {
        bob: flipFirstByteBase64(envelope.wrappedKeys.bob),
      },
    };
    expect(
      await openEnvelope(
        tamperedWrappedKeys,
        alice.signing.publicKey,
        bob.rsa.privateKey,
        "bob",
      ),
    ).toBeNull();
  });

  it("rejects a valid ciphertext whose 'from' was forged by signing with the wrong key", async () => {
    const alice = await createActor("alice");
    const bob = await createActor("bob");
    const mallory = await createActor("mallory");

    // Mallory encrypts to Bob's public RSA key and stamps `from: "alice"`,
    // signing with Mallory's ECDSA key instead of Alice's.
    const forged = await encryptForRecipients(
      { text: "Spoofed message" },
      "text",
      { bob: bob.rsa.publicKey },
      mallory.signing.privateKey,
      { roomId: "room-1", from: "alice" },
    );

    // Bob verifies against Alice's pinned ECDSA key and must reject it.
    expect(
      await openEnvelope(
        forged,
        alice.signing.publicKey,
        bob.rsa.privateKey,
        "bob",
      ),
    ).toBeNull();
  });
});
