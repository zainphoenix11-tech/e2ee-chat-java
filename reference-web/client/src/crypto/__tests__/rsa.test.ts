import { describe, expect, it } from "vitest";
import { decryptAesGcm, encryptAesGcm, generateAesKey } from "../aes.ts";
import { utf8ToBytes } from "../encoding.ts";
import {
  exportRsaPublicKeySpki,
  generateRsaKeyPair,
  importRsaPublicKeySpki,
  unwrapAesKey,
  wrapAesKey,
} from "../rsa.ts";

describe("crypto/rsa", () => {
  it("generates non-extractable RSA-OAEP 2048 key pairs", async () => {
    const pair = await generateRsaKeyPair();
    expect(pair.privateKey.extractable).toBe(false);
    expect(pair.privateKey.algorithm.name).toBe("RSA-OAEP");
    await expect(
      globalThis.crypto.subtle.exportKey("pkcs8", pair.privateKey),
    ).rejects.toThrow();
  });

  it("exports/imports SPKI public keys and wraps/unwraps an AES key", async () => {
    const bob = await generateRsaKeyPair();
    const bobSpki = await exportRsaPublicKeySpki(bob.publicKey);
    const importedBobPub = await importRsaPublicKeySpki(bobSpki);

    const aesKey = await generateAesKey();
    const { iv, ciphertext } = await encryptAesGcm(
      utf8ToBytes("secret payload"),
      aesKey,
    );

    const wrapped = await wrapAesKey(aesKey, importedBobPub);
    const unwrapped = await unwrapAesKey(wrapped, bob.privateKey);
    expect(unwrapped.extractable).toBe(false);

    const decrypted = await decryptAesGcm(ciphertext, unwrapped, iv);
    expect(new TextDecoder().decode(decrypted)).toBe("secret payload");
  });

  it("fails to unwrap with a different user's RSA private key", async () => {
    const bob = await generateRsaKeyPair();
    const eve = await generateRsaKeyPair();
    const aesKey = await generateAesKey();

    const wrappedForBob = await wrapAesKey(aesKey, bob.publicKey);
    await expect(unwrapAesKey(wrappedForBob, eve.privateKey)).rejects.toThrow();
  });
});
