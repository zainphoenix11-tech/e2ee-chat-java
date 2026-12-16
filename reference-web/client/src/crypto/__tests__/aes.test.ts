import { describe, expect, it } from "vitest";
import {
  AES_GCM_IV_BYTES,
  decryptAesGcm,
  encryptAesGcm,
  generateAesKey,
  generateIv,
} from "../aes.ts";
import { bytesToUtf8, utf8ToBytes } from "../encoding.ts";

describe("crypto/aes", () => {
  it("encrypts and decrypts with a fresh 12-byte IV", async () => {
    const key = await generateAesKey();
    const iv = generateIv();
    expect(iv.byteLength).toBe(AES_GCM_IV_BYTES);

    const { iv: usedIv, ciphertext } = await encryptAesGcm(
      utf8ToBytes("AES-256-GCM test"),
      key,
      iv,
    );
    const plaintext = await decryptAesGcm(ciphertext, key, usedIv);
    expect(bytesToUtf8(plaintext)).toBe("AES-256-GCM test");
  });

  it("rejects wrong key, tampered ciphertext, or tampered IV", async () => {
    const key1 = await generateAesKey();
    const key2 = await generateAesKey();
    const { iv, ciphertext } = await encryptAesGcm(
      utf8ToBytes("authenticated message"),
      key1,
    );

    await expect(decryptAesGcm(ciphertext, key2, iv)).rejects.toThrow();

    const tamperedCt = new Uint8Array(ciphertext);
    tamperedCt[0] ^= 0xff;
    await expect(decryptAesGcm(tamperedCt, key1, iv)).rejects.toThrow();

    const tamperedIv = new Uint8Array(iv);
    tamperedIv[0] ^= 0x01;
    await expect(decryptAesGcm(ciphertext, key1, tamperedIv)).rejects.toThrow();
  });
});
