import "fake-indexeddb/auto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createVaultSalt,
  deriveVaultKey,
  exportRsaPublicKeySpki,
  exportSigningPublicKeySpki,
  generateRsaKeyPair,
  generateSigningKeyPair,
} from "../../../crypto/index.ts";
import { SessionStore } from "../../../state/sessionStore.ts";
import {
  appendRoomMessage,
  initializeAccountStorage,
  saveRoomHistory,
  unlockAccountVault,
  type StoredIdentity,
} from "../../../storage/index.ts";
import {
  createEphemeralMessage,
  EPHEMERAL_TICK_INTERVAL_MS,
  formatRemainingCountdown,
  getMessageDisplayText,
  pruneExpiredMessagesByRoom,
  startEphemeralSweepTimer,
  type EphemeralChatMessage,
} from "../ephemeralMessages.ts";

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

describe("features/ephemeral", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("removes an expiring message after its timer using fake timers and zeroes its byte buffer", () => {
    vi.useFakeTimers();
    const baseTime = 1_700_000_000_000;
    vi.setSystemTime(baseTime);

    const secretText = "Top secret ephemeral message";
    const msg = createEphemeralMessage({
      id: "m-1",
      from: "alice",
      text: secretText,
      ts: baseTime,
      isOwn: true,
      expiresAt: baseTime + 5_000,
    });

    expect(msg.ephemeralBytes).toBeInstanceOf(Uint8Array);
    expect(msg.ephemeralBytes!.byteLength).toBeGreaterThan(0);
    expect(getMessageDisplayText(msg)).toBe(secretText);
    expect(formatRemainingCountdown(msg.expiresAt!, baseTime)).toBe("5s");

    const retainedBuffer = msg.ephemeralBytes!;
    let rooms: Record<string, EphemeralChatMessage[]> = {
      "room-1": [msg],
    };

    const stop = startEphemeralSweepTimer((tickNow) => {
      const { next, changed } = pruneExpiredMessagesByRoom(rooms, tickNow);
      if (changed) {
        rooms = next;
      }
    });

    // Before expiry, message and non-zero bytes remain.
    vi.advanceTimersByTime(4_750);
    expect(rooms["room-1"]).toHaveLength(1);
    expect(retainedBuffer.some((b) => b !== 0)).toBe(true);
    expect(formatRemainingCountdown(msg.expiresAt!, Date.now())).toBe("1s");

    // Crossing the 5s deadline triggers removal and .fill(0) on the buffer.
    vi.advanceTimersByTime(EPHEMERAL_TICK_INTERVAL_MS);
    expect(rooms["room-1"]).toHaveLength(0);
    expect(retainedBuffer.every((b) => b === 0)).toBe(true);

    stop();
  });

  it("drops an already-expired message on receipt", async () => {
    vi.useFakeTimers();
    const baseTime = 1_700_000_000_000;
    vi.setSystemTime(baseTime);

    const aliceId = await createTestIdentity();
    const bobId = await createTestIdentity();
    const alice = await SessionStore.fromIdentity({
      roomId: "room-ephemeral",
      userId: "alice",
      identity: aliceId,
    });
    const bob = await SessionStore.fromIdentity({
      roomId: "room-ephemeral",
      userId: "bob",
      identity: bobId,
    });

    await alice.handleIncomingEnvelope(await bob.createHelloEnvelope(baseTime));
    await bob.handleIncomingEnvelope(await alice.createHelloEnvelope(baseTime));

    const { envelope: alreadyExpired } = await bob.encryptTextMessage(
      "expired before delivery",
      baseTime,
      undefined,
      baseTime + 5_000,
    );

    // Advance time past expiresAt before Alice receives the envelope.
    vi.setSystemTime(baseTime + 5_001);
    const expiredResult = await alice.handleIncomingEnvelope(alreadyExpired);
    expect(expiredResult).toEqual({
      action: "dropped",
      reason: "expired",
    });

    // A non-expired message is accepted and preserves expiresAt.
    const validExpiresAt = baseTime + 15_000;
    const { envelope: validEnvelope } = await bob.encryptTextMessage(
      "still valid",
      baseTime + 5_001,
      undefined,
      validExpiresAt,
    );
    const validResult = await alice.handleIncomingEnvelope(validEnvelope);
    expect(validResult).toEqual({
      action: "text",
      from: "bob",
      text: "still valid",
      ts: baseTime + 5_001,
      expiresAt: validExpiresAt,
    });
  });

  it("never persists self-destructing messages to encrypted IndexedDB storage", async () => {
    const username = `ephemeral_user_${Date.now()}`;
    const identity = await createTestIdentity();
    const salt = createVaultSalt();
    const vaultKey = await deriveVaultKey("correct horse battery staple", salt);

    await initializeAccountStorage(username, vaultKey, salt, identity);

    const normalMsg = {
      id: "normal-1",
      from: username,
      text: "persistent message",
      ts: 1000,
      isOwn: true,
    };
    const ephemeralMsg = {
      id: "eph-1",
      from: username,
      text: "must never be stored",
      ts: 1001,
      isOwn: true,
      expiresAt: Date.now() + 30_000,
    };

    const saved = await saveRoomHistory(username, vaultKey, "room-test", [
      normalMsg,
      ephemeralMsg,
    ]);
    expect(saved).toEqual([normalMsg]);

    const afterAppend = await appendRoomMessage(
      username,
      vaultKey,
      "room-test",
      ephemeralMsg,
      saved,
    );
    expect(afterAppend).toEqual([normalMsg]);

    const unlocked = await unlockAccountVault(username, vaultKey);
    expect(unlocked?.roomHistories["room-test"]).toEqual([normalMsg]);
  });
});
