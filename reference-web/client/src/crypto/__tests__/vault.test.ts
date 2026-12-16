import { describe, expect, it } from "vitest";
import {
  base64ToBytes,
  bytesToBase64,
  createVaultSalt,
  decryptRecord,
  deriveLoginSecret,
  deriveVaultKey,
  encryptRecord,
  utf8ToBytes,
} from "../index.ts";

describe("crypto/vault", () => {
  it("creates 16-byte random vault salts and derives a non-extractable AES-GCM 256 key", async () => {
    const salt1 = createVaultSalt();
    const salt2 = createVaultSalt();

    expect(salt1.byteLength).toBe(16);
    expect(salt2.byteLength).toBe(16);
    expect(bytesToBase64(salt1)).not.toBe(bytesToBase64(salt2));

    const vaultKey = await deriveVaultKey("strong-passphrase-123", salt1);
    expect(vaultKey.type).toBe("secret");
    expect(vaultKey.extractable).toBe(false);
    expect(vaultKey.algorithm).toMatchObject({ name: "AES-GCM", length: 256 });
    expect(vaultKey.usages).toEqual(
      expect.arrayContaining(["encrypt", "decrypt"]),
    );
  });

  it("encrypts and decrypts records with fresh 12-byte IVs", async () => {
    const salt = createVaultSalt();
    const vaultKey = await deriveVaultKey("strong-passphrase-123", salt);

    const payload = { ok: true, count: 42, items: ["a", "b"] };
    const blob1 = await encryptRecord(vaultKey, "vault-ok", payload);
    const blob2 = await encryptRecord(vaultKey, "vault-ok", payload);

    expect(base64ToBytes(blob1.iv).byteLength).toBe(12);
    expect(base64ToBytes(blob2.iv).byteLength).toBe(12);
    expect(blob1.iv).not.toBe(blob2.iv);

    const decrypted = await decryptRecord<typeof payload>(
      vaultKey,
      "vault-ok",
      blob1,
    );
    expect(decrypted).toEqual(payload);
  });

  it("prevents a vault key from decrypting data encrypted under a key derived from loginSecret", async () => {
    const password = "shared-password-999";
    const username = "alice";
    const loginSecretB64 = await deriveLoginSecret(password, username);

    const loginDerivedKey = await globalThis.crypto.subtle.importKey(
      "raw",
      base64ToBytes(loginSecretB64),
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );

    const encryptedWithLoginKey = await encryptRecord(
      loginDerivedKey,
      "vault-ok",
      { secret: "data" },
    );

    // Even if someone passes the exact auth salt to deriveVaultKey, the "vault"
    // domain label guarantees the keys remain cryptographically separated.
    const vaultKeyWithSameSalt = await deriveVaultKey(
      password,
      utf8ToBytes(`e2ee-auth:${username}`),
    );
    const vaultKeyWithRandomSalt = await deriveVaultKey(
      password,
      createVaultSalt(),
    );

    await expect(
      decryptRecord(vaultKeyWithSameSalt, "vault-ok", encryptedWithLoginKey),
    ).resolves.toBeNull();
    await expect(
      decryptRecord(vaultKeyWithRandomSalt, "vault-ok", encryptedWithLoginKey),
    ).resolves.toBeNull();
  });

  it("returns null on wrong password, moved recordName, or tampered ciphertext/IV", async () => {
    const salt = createVaultSalt();
    const rightKey = await deriveVaultKey("right-password-123", salt);
    const wrongKey = await deriveVaultKey("wrong-password-123", salt);

    const blob = await encryptRecord(rightKey, "history:room-1", [
      { text: "hello" },
    ]);

    // Wrong password
    await expect(
      decryptRecord(wrongKey, "history:room-1", blob),
    ).resolves.toBeNull();

    // Moved to a different recordName (AES-GCM AAD mismatch)
    await expect(
      decryptRecord(rightKey, "history:room-2", blob),
    ).resolves.toBeNull();

    // Tampered ciphertext
    const ctBytes = base64ToBytes(blob.ct);
    ctBytes[0] ^= 0xff;
    await expect(
      decryptRecord(rightKey, "history:room-1", {
        iv: blob.iv,
        ct: bytesToBase64(ctBytes),
      }),
    ).resolves.toBeNull();

    // Tampered IV
    const ivBytes = base64ToBytes(blob.iv);
    ivBytes[0] ^= 0x01;
    await expect(
      decryptRecord(rightKey, "history:room-1", {
        iv: bytesToBase64(ivBytes),
        ct: blob.ct,
      }),
    ).resolves.toBeNull();

    // Malformed blobs never throw
    await expect(
      decryptRecord(rightKey, "history:room-1", null),
    ).resolves.toBeNull();
    await expect(
      decryptRecord(rightKey, "history:room-1", { iv: "bad", ct: "bad" }),
    ).resolves.toBeNull();
  });
});
