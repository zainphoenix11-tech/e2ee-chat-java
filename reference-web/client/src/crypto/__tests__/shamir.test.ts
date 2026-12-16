import { describe, expect, it } from "vitest";
import { combine, split } from "../index.ts";

function allCombinations<T>(items: readonly T[], k: number): T[][] {
  const result: T[][] = [];
  function backtrack(start: number, current: T[]): void {
    if (current.length === k) {
      result.push([...current]);
      return;
    }
    for (let i = start; i < items.length; i += 1) {
      current.push(items[i]);
      backtrack(i + 1, current);
      current.pop();
    }
  }
  backtrack(0, []);
  return result;
}

describe("crypto/shamir", () => {
  it("reconstructs the secret from any K shares across all subsets and fails with K-1 shares", () => {
    const secret = new Uint8Array(32);
    globalThis.crypto.getRandomValues(secret);

    const shares = split(secret, 5, 3);
    expect(shares).toHaveLength(5);
    shares.forEach((share, idx) => {
      expect(share.startsWith(`${idx + 1}:`)).toBe(true);
    });

    // Every 3-of-5 combination reconstructs the exact secret.
    for (const subset of allCombinations(shares, 3)) {
      expect(combine(subset)).toEqual(secret);
    }

    // Passing all 5 shares also reconstructs the exact secret.
    expect(combine(shares)).toEqual(secret);

    // Passing K - 1 (2) shares does not reconstruct the secret.
    for (const insufficient of allCombinations(shares, 2)) {
      expect(combine(insufficient)).not.toEqual(secret);
    }
  });

  it("round-trips a full 64-byte secret including leading zero bytes", () => {
    const secret64 = new Uint8Array(64);
    globalThis.crypto.getRandomValues(secret64);
    secret64[0] = 0x00;
    secret64[1] = 0x00;
    secret64[63] = 0xff;

    const shares = split(secret64, 6, 4);
    expect(shares).toHaveLength(6);
    expect(combine([shares[0], shares[2], shares[4], shares[5]])).toEqual(
      secret64,
    );
  });

  it("produces different shares on every split call", () => {
    const secret = new Uint8Array([10, 20, 30, 40, 50]);
    const sharesA = split(secret, 3, 2);
    const sharesB = split(secret, 3, 2);

    expect(sharesA).not.toEqual(sharesB);
    expect(combine(sharesA.slice(0, 2))).toEqual(secret);
    expect(combine(sharesB.slice(1, 3))).toEqual(secret);
  });

  it("rejects invalid split parameters and invalid combine inputs", () => {
    const validSecret = new Uint8Array([1, 2, 3, 4]);

    expect(() => split(new Uint8Array(0), 3, 2)).toThrow();
    expect(() => split(new Uint8Array(65), 3, 2)).toThrow();
    expect(() => split(validSecret, 3, 1)).toThrow();
    expect(() => split(validSecret, 2, 3)).toThrow();
    expect(() => split(validSecret, 7, 3)).toThrow();
    expect(() => split(validSecret, 3.5, 2)).toThrow();
    expect(() => split(validSecret, 3, 2.5)).toThrow();

    const shares = split(validSecret, 3, 2);
    expect(() => combine([])).toThrow();
    expect(() => combine([shares[0]])).toThrow();
    expect(() => combine([shares[0], shares[0]])).toThrow();
    expect(() => combine([shares[0], "7:abcd"])).toThrow();
    expect(() => combine([shares[0], "bad-share"])).toThrow();
  });
});
