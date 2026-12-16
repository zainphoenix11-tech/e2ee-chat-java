import { describe, expect, it } from "vitest";
import {
  base64ToBytes,
  base64ToUtf8,
  bytesToBase64,
  bytesToUtf8,
  utf8ToBase64,
  utf8ToBytes,
} from "../encoding.ts";

describe("crypto/encoding", () => {
  it("round-trips binary byte arrays including large buffers", () => {
    const raw = new Uint8Array(70_000);
    for (let i = 0; i < raw.length; i += 1) {
      raw[i] = i % 256;
    }

    const encoded = bytesToBase64(raw);
    const decoded = base64ToBytes(encoded);
    expect(decoded).toEqual(raw);
  });

  it("round-trips ASCII, accented, and emoji UTF-8 text via Base64", () => {
    const sample = "Hello E2EE 🔐 — café 日本語";
    expect(bytesToUtf8(utf8ToBytes(sample))).toBe(sample);
    expect(base64ToUtf8(utf8ToBase64(sample))).toBe(sample);
  });
});
