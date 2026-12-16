import "fake-indexeddb/auto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createVaultSalt,
  deriveVaultKey,
  exportRsaPublicKeySpki,
  exportSigningPublicKeySpki,
  generateRsaKeyPair,
  generateSigningKeyPair,
} from "../../crypto/index.ts";
import {
  appendRoomMessage,
  deleteRoomHistory,
  getAccountDbName,
  initializeAccountStorage,
  inspectLocalAccount,
  MAX_CONTACTS,
  MAX_HISTORY_MESSAGES_PER_ROOM,
  MAX_REPLAY_CACHE_SIGNATURES,
  saveContacts,
  savePinnedPeers,
  saveReplayCache,
  saveRoomHistory,
  saveVerifiedFingerprints,
  StorageError,
  type StoredChatMessage,
  type StoredContact,
  type StoredIdentity,
  unlockAccountVault,
  wipeAccountData,
} from "../index.ts";

async function createTestIdentity(): Promise<StoredIdentity> {
  const [rsaKeyPair, ecdsaKeyPair] = await Promise.all([
    generateRsaKeyPair(),
    generateSigningKeyPair(),
  ]);
  const [rsaSpkiB64, ecdsaSpkiB64] = await Promise.all([
    exportRsaPublicKeySpki(rsaKeyPair.publicKey),
    exportSigningPublicKeySpki(ecdsaKeyPair.publicKey),
  ]);
  return { rsaKeyPair, ecdsaKeyPair, rsaSpkiB64, ecdsaSpkiB64 };
}

describe("storage/accountVault", () => {
  const createdUsers: string[] = [];

  afterEach(async () => {
    vi.unstubAllGlobals();
    while (createdUsers.length > 0) {
      const user = createdUsers.pop()!;
      await wipeAccountData(user).catch(() => {});
    }
  });

  it("isolates each account into its own lowercase-username IndexedDB database", async () => {
    createdUsers.push("alice", "bob");
    expect(getAccountDbName("Alice")).toBe("e2ee-chat-account:alice");
    expect(getAccountDbName("Bob")).toBe("e2ee-chat-account:bob");

    const saltA = createVaultSalt();
    const keyA = await deriveVaultKey("alice-password-123", saltA);
    const idA = await createTestIdentity();
    await initializeAccountStorage("Alice", keyA, saltA, idA);
    await saveRoomHistory("alice", keyA, "general", [
      { id: "1", from: "alice", text: "alice only", ts: 100, isOwn: true },
    ]);

    const saltB = createVaultSalt();
    const keyB = await deriveVaultKey("bob-password-123", saltB);
    const idB = await createTestIdentity();
    await initializeAccountStorage("bob", keyB, saltB, idB);
    await saveRoomHistory("bob", keyB, "general", [
      { id: "2", from: "bob", text: "bob only", ts: 200, isOwn: true },
    ]);

    const unlockedA = await unlockAccountVault("alice", keyA);
    const unlockedB = await unlockAccountVault("bob", keyB);
    expect(unlockedA?.roomHistories.general?.map((m) => m.text)).toEqual([
      "alice only",
    ]);
    expect(unlockedB?.roomHistories.general?.map((m) => m.text)).toEqual([
      "bob only",
    ]);
    expect(unlockedA?.identity.rsaSpkiB64).toBe(idA.rsaSpkiB64);
    expect(unlockedB?.identity.rsaSpkiB64).toBe(idB.rsaSpkiB64);
  });

  it("detects wrong passwords via the vault-ok record without throwing", async () => {
    createdUsers.push("carol");
    const salt = createVaultSalt();
    const rightKey = await deriveVaultKey("correct-password-123", salt);
    const wrongKey = await deriveVaultKey("wrong-password-123", salt);
    const identity = await createTestIdentity();

    await initializeAccountStorage("carol", rightKey, salt, identity);
    await expect(unlockAccountVault("carol", wrongKey)).resolves.toBeNull();

    const unlocked = await unlockAccountVault("carol", rightKey);
    expect(unlocked).not.toBeNull();
    expect(unlocked?.identity.rsaKeyPair.privateKey.extractable).toBe(false);
    expect(unlocked?.identity.ecdsaKeyPair.privateKey.extractable).toBe(false);
  });

  it("keeps the last 1000 messages per room and NEVER writes messages with expiresAt", async () => {
    createdUsers.push("dave");
    const salt = createVaultSalt();
    const key = await deriveVaultKey("dave-password-123", salt);
    const identity = await createTestIdentity();
    await initializeAccountStorage("dave", key, salt, identity);

    const many: StoredChatMessage[] = [];
    for (let i = 0; i < 1050; i += 1) {
      many.push({
        id: `m-${i}`,
        from: "dave",
        text: `msg-${i}`,
        ts: i,
        isOwn: true,
      });
    }
    many.push({
      id: "ephemeral-1",
      from: "dave",
      text: "burn after reading",
      ts: 9999,
      isOwn: true,
      expiresAt: Date.now() + 30_000,
    });

    const saved = await saveRoomHistory("dave", key, "room-1", many);
    expect(saved).toHaveLength(MAX_HISTORY_MESSAGES_PER_ROOM);
    expect(saved[0]?.id).toBe("m-50");
    expect(saved[saved.length - 1]?.id).toBe("m-1049");

    // Appending an expiresAt message must not persist it.
    const afterEphemeral = await appendRoomMessage(
      "dave",
      key,
      "room-1",
      {
        id: "ephemeral-2",
        from: "alice",
        text: "secret self destruct",
        ts: 10000,
        isOwn: false,
        expiresAt: Date.now() + 5000,
      },
      saved,
    );
    expect(afterEphemeral).toHaveLength(MAX_HISTORY_MESSAGES_PER_ROOM);

    const unlocked = await unlockAccountVault("dave", key);
    const persisted = unlocked?.roomHistories["room-1"] ?? [];
    expect(persisted).toHaveLength(MAX_HISTORY_MESSAGES_PER_ROOM);
    expect(persisted.some((m) => m.id.startsWith("ephemeral-"))).toBe(false);
  });

  it("persists pinned peers, verified fingerprints, and last 2000 replay sigs, and wipes cleanly", async () => {
    createdUsers.push("erin");
    const salt = createVaultSalt();
    const key = await deriveVaultKey("erin-password-123", salt);
    const identity = await createTestIdentity();
    await initializeAccountStorage("erin", key, salt, identity);

    await savePinnedPeers("erin", key, {
      bob: {
        displayName: "bob",
        rsaSpkiB64: "bob-rsa",
        ecdsaSpkiB64: "bob-ecdsa",
      },
    });
    await saveVerifiedFingerprints("erin", key, {
      bob: "ABCDEF1234567890",
    });

    const sigs = Array.from({ length: 2050 }, (_, idx) => `sig-${idx}`);
    await saveReplayCache("erin", key, sigs);

    const unlocked = await unlockAccountVault("erin", key);
    expect(unlocked?.pinnedPeers.bob).toEqual({
      displayName: "bob",
      rsaSpkiB64: "bob-rsa",
      ecdsaSpkiB64: "bob-ecdsa",
    });
    expect(unlocked?.verifiedFingerprints.bob).toBe("ABCDEF1234567890");
    expect(unlocked?.replayCache).toHaveLength(MAX_REPLAY_CACHE_SIGNATURES);
    expect(unlocked?.replayCache[0]).toBe("sig-50");
    expect(unlocked?.replayCache[1999]).toBe("sig-2049");

    await wipeAccountData("erin");
    const afterWipe = await inspectLocalAccount("erin");
    expect(afterWipe.identity).toBeNull();
    expect(afterWipe.vaultSalt).toBeNull();
    expect(afterWipe.vaultOk).toBeNull();
  });

  it("wraps IndexedDB unavailability/errors in StorageError instead of crashing", async () => {
    vi.stubGlobal("indexedDB", {
      open() {
        throw new Error("SecurityError: IndexedDB disabled");
      },
    });

    await expect(inspectLocalAccount("alice")).rejects.toBeInstanceOf(
      StorageError,
    );
  });

  it("persists up to 100 encrypted contacts per account and deletes room history cleanly", async () => {
    createdUsers.push("frank");
    const salt = createVaultSalt();
    const key = await deriveVaultKey("frank-password-123", salt);
    const identity = await createTestIdentity();
    await initializeAccountStorage("frank", key, salt, identity);

    const contacts: StoredContact[] = Array.from(
      { length: MAX_CONTACTS + 5 },
      (_, i) => ({
        username: `peer_${i}`,
        directoryKeys: {
          rsaSpkiB64: `rsa-${i}`,
          ecdsaSpkiB64: `ecdsa-${i}`,
        },
        addedAt: 1000 + i,
      }),
    );

    const saved = await saveContacts("frank", key, contacts);
    expect(saved).toHaveLength(MAX_CONTACTS);

    await saveRoomHistory("frank", key, "dm:frank:peer_0", [
      { id: "m1", from: "frank", text: "hi", ts: 100, isOwn: true },
    ]);
    await deleteRoomHistory("frank", "dm:frank:peer_0");

    const unlocked = await unlockAccountVault("frank", key);
    expect(unlocked?.contacts).toHaveLength(MAX_CONTACTS);
    expect(unlocked?.contacts[0]?.username).toBe("peer_0");
    expect(unlocked?.roomHistories["dm:frank:peer_0"]).toBeUndefined();
  });
});
