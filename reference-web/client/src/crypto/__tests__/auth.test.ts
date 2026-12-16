import { describe, expect, it } from "vitest";
import { base64ToBytes, deriveLoginSecret } from "../index.ts";

describe("crypto/auth", () => {
  it("derives a deterministic 32-byte Base64 login secret for the same password and username", async () => {
    const s1 = await deriveLoginSecret("correct-horse-battery-staple", "alice");
    const s2 = await deriveLoginSecret("correct-horse-battery-staple", "alice");
    const sMixedCase = await deriveLoginSecret(
      "correct-horse-battery-staple",
      "AlIcE",
    );

    expect(s1).toBe(s2);
    expect(s1).toBe(sMixedCase);
    expect(base64ToBytes(s1).byteLength).toBe(32);
  });

  it("produces different login secrets for different passwords or usernames", async () => {
    const alice1 = await deriveLoginSecret("password-one-123", "alice");
    const alice2 = await deriveLoginSecret("password-two-123", "alice");
    const bob1 = await deriveLoginSecret("password-one-123", "bob");

    expect(alice1).not.toBe(alice2);
    expect(alice1).not.toBe(bob1);
  });
});
