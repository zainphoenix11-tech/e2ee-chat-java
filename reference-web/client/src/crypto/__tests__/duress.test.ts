import { describe, expect, it } from "vitest";
import {
  base64ToBytes,
  constantTimeEqualBytes,
  createDuressHashRecord,
  DURESS_HASH_BYTES,
  DURESS_ITERATIONS,
  DURESS_SALT_BYTES,
  verifyDuressPassword,
} from "../index.ts";

describe("crypto/duress", () => {
  it("rejects duress passwords shorter than 10 characters", async () => {
    await expect(createDuressHashRecord("short123")).rejects.toThrow(
      "at least 10 characters",
    );
    await expect(createDuressHashRecord("")).rejects.toThrow(
      "at least 10 characters",
    );
  });

  it("creates a salted PBKDF2-SHA-256 hash (310,000 iterations, 16-byte random salt) and never stores plaintext", async () => {
    const duressPw = "panic-wipe-password-1";
    const record1 = await createDuressHashRecord(duressPw);
    const record2 = await createDuressHashRecord(duressPw);

    expect(record1.iterations).toBe(DURESS_ITERATIONS);
    expect(DURESS_ITERATIONS).toBe(310_000);

    const salt1 = base64ToBytes(record1.saltB64);
    const salt2 = base64ToBytes(record2.saltB64);
    const hash1 = base64ToBytes(record1.hashB64);
    const hash2 = base64ToBytes(record2.hashB64);

    expect(salt1.byteLength).toBe(DURESS_SALT_BYTES);
    expect(salt2.byteLength).toBe(DURESS_SALT_BYTES);
    expect(hash1.byteLength).toBe(DURESS_HASH_BYTES);
    expect(record1.saltB64).not.toBe(record2.saltB64);
    expect(record1.hashB64).not.toBe(record2.hashB64);
    expect(record1.hashB64).not.toContain(duressPw);
    expect(record1.saltB64).not.toContain(duressPw);
    expect(constantTimeEqualBytes(hash1, hash2)).toBe(false);

    await expect(verifyDuressPassword(duressPw, record1)).resolves.toBe(true);
    await expect(verifyDuressPassword(duressPw, record2)).resolves.toBe(true);
    await expect(
      verifyDuressPassword("different-password-1", record1),
    ).resolves.toBe(false);
    await expect(verifyDuressPassword(duressPw, null)).resolves.toBe(false);
  });

  it("compares byte arrays in constant time helper", () => {
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3, 4]);
    const c = new Uint8Array([1, 2, 3, 5]);
    const d = new Uint8Array([1, 2, 3]);

    expect(constantTimeEqualBytes(a, b)).toBe(true);
    expect(constantTimeEqualBytes(a, c)).toBe(false);
    expect(constantTimeEqualBytes(a, d)).toBe(false);
  });
});
