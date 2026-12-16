import { describe, expect, it } from "vitest";
import {
  base64ToBytes,
  bytesToBase64,
  createVault,
  extractVaultIdFromBlob,
  openVault,
} from "../index.ts";

describe("crypto/vault-share", () => {
  it("round-trips plaintext through createVault and openVault with any K shares", async () => {
    const secretText =
      "Emergency recovery seed: alpha bravo charlie\nLine 2: 🔐";
    const vault = await createVault(secretText, 4, 3);

    expect(vault.vaultId).toMatch(/^[0-9a-f]{32}$/);
    expect(extractVaultIdFromBlob(vault.vaultBlob)).toBe(vault.vaultId);
    expect(vault.shares).toHaveLength(4);

    await expect(
      openVault(vault.vaultBlob, [
        vault.shares[0],
        vault.shares[2],
        vault.shares[3],
      ]),
    ).resolves.toBe(secretText);

    await expect(
      openVault(vault.vaultBlob, vault.shares),
    ).resolves.toBe(secretText);
  });

  it("returns null safely when fewer than K shares, wrong shares, or tampered blobs are given", async () => {
    const vault = await createVault("top secret group note", 4, 3);

    // Fewer than K shares
    await expect(
      openVault(vault.vaultBlob, vault.shares.slice(0, 2)),
    ).resolves.toBeNull();
    await expect(
      openVault(vault.vaultBlob, [vault.shares[0]]),
    ).resolves.toBeNull();

    // Tampered share hex
    const [idx, hex] = vault.shares[1].split(":");
    const flippedHex = `${hex.slice(0, -1)}${hex.endsWith("0") ? "1" : "0"}`;
    await expect(
      openVault(vault.vaultBlob, [
        vault.shares[0],
        `${idx}:${flippedHex}`,
        vault.shares[2],
      ]),
    ).resolves.toBeNull();

    // Tampered vaultBlob ciphertext
    const blobBytes = base64ToBytes(vault.vaultBlob);
    blobBytes[blobBytes.length - 1] ^= 0xff;
    await expect(
      openVault(bytesToBase64(blobBytes), vault.shares.slice(0, 3)),
    ).resolves.toBeNull();

    // Tampered vaultId inside blob (AAD mismatch)
    const idTamperedBytes = base64ToBytes(vault.vaultBlob);
    idTamperedBytes[15] ^= 0x01;
    await expect(
      openVault(bytesToBase64(idTamperedBytes), vault.shares.slice(0, 3)),
    ).resolves.toBeNull();

    // Malformed / truncated blob
    await expect(
      openVault("not-valid-base64!!!", vault.shares.slice(0, 3)),
    ).resolves.toBeNull();
    await expect(openVault("", vault.shares)).resolves.toBeNull();
  });

  it("generates distinct vaultBlobs, vaultIds, and shares on every call", async () => {
    const v1 = await createVault("identical plaintext", 3, 2);
    const v2 = await createVault("identical plaintext", 3, 2);

    expect(v1.vaultId).not.toBe(v2.vaultId);
    expect(v1.vaultBlob).not.toBe(v2.vaultBlob);
    expect(v1.shares).not.toEqual(v2.shares);
  });
});
