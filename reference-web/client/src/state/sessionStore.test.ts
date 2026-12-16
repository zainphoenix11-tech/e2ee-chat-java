import { describe, expect, it, vi } from "vitest";
import {
  buildHello,
  computeSafetyFingerprint,
  encryptForRecipients,
  exportRsaPublicKeySpki,
  exportSigningPublicKeySpki,
  generateRsaKeyPair,
  generateSigningKeyPair,
} from "../crypto/index.ts";
import type { StoredIdentity } from "../storage/index.ts";
import {
  PeerRegistry,
  SessionStore,
  type SessionStoreCallbacks,
} from "./sessionStore.ts";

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

async function createTestSession(
  roomId: string,
  userId: string,
  options: {
    maxReplaySignatures?: number;
    callbacks?: SessionStoreCallbacks;
  } = {},
): Promise<SessionStore> {
  const identity = await createTestIdentity();
  return SessionStore.fromIdentity({
    roomId,
    userId,
    identity,
    maxReplaySignatures: options.maxReplaySignatures,
    callbacks: options.callbacks,
  });
}

describe("state/sessionStore", () => {
  it("loads persisted non-extractable RSA and ECDSA keys from identity", async () => {
    const identity = await createTestIdentity();
    const alice = await SessionStore.fromIdentity({
      roomId: "room-1",
      userId: "alice",
      identity,
    });
    expect(alice.rsaKeyPair.privateKey.extractable).toBe(false);
    expect(alice.ecdsaKeyPair.privateKey.extractable).toBe(false);
    expect(alice.rsaSpkiB64).toBe(identity.rsaSpkiB64);
    expect(alice.ecdsaSpkiB64).toBe(identity.ecdsaSpkiB64);
    expect(alice.getKeybook().size).toBe(0);
  });

  it("pins a new peer on valid hello, replies once, and avoids ping-pong", async () => {
    const alice = await createTestSession("room-1", "alice");
    const bob = await createTestSession("room-1", "bob");

    const bobHello1 = await bob.createHelloEnvelope(1000);
    const res1 = await alice.handleIncomingEnvelope(bobHello1);
    expect(res1).toEqual({
      action: "peer-pinned",
      userId: "bob",
      shouldReplyHello: true,
    });
    expect(alice.getKeybook().has("bob")).toBe(true);

    const bobHello2 = await bob.createHelloEnvelope(2000);
    const res2 = await alice.handleIncomingEnvelope(bobHello2);
    expect(res2).toEqual({
      action: "peer-already-pinned",
      userId: "bob",
    });
  });

  it("drops messages from unknown senders and forged 'from' envelopes", async () => {
    const alice = await createTestSession("room-1", "alice");
    const bob = await createTestSession("room-1", "bob");
    const mallory = await createTestSession("room-1", "mallory");

    const bobHello = await bob.createHelloEnvelope(1000);
    await bob.handleIncomingEnvelope(await alice.createHelloEnvelope(1000));
    const earlyText = await bob.encryptTextMessage("too early", 1001);
    expect(await alice.handleIncomingEnvelope(earlyText.envelope)).toEqual({
      action: "dropped",
      reason: "unknown-sender",
    });

    await alice.handleIncomingEnvelope(bobHello);

    const forged = await encryptForRecipients(
      { text: "I am Bob" },
      "text",
      { alice: alice.rsaKeyPair.publicKey },
      mallory.ecdsaKeyPair.privateKey,
      { roomId: "room-1", from: "bob", ts: 1002 },
    );
    expect(await alice.handleIncomingEnvelope(forged)).toEqual({
      action: "dropped",
      reason: "invalid-signature",
    });
  });

  it("drops replayed envelopes within the 2,000-signature window", async () => {
    const alice = await createTestSession("room-1", "alice");
    const bob = await createTestSession("room-1", "bob");

    await alice.handleIncomingEnvelope(await bob.createHelloEnvelope(1000));
    await bob.handleIncomingEnvelope(await alice.createHelloEnvelope(1000));

    const { envelope } = await bob.encryptTextMessage("Once only", 1001);

    expect(await alice.handleIncomingEnvelope(envelope)).toEqual({
      action: "text",
      from: "bob",
      text: "Once only",
      ts: 1001,
    });

    expect(await alice.handleIncomingEnvelope(envelope)).toEqual({
      action: "dropped",
      reason: "replay",
    });
  });

  it("evicts old signatures once the replay cache exceeds its capacity", async () => {
    const alice = await createTestSession("room-1", "alice", {
      maxReplaySignatures: 2,
    });
    const bob = await createTestSession("room-1", "bob");

    await alice.handleIncomingEnvelope(await bob.createHelloEnvelope(1000));
    await bob.handleIncomingEnvelope(await alice.createHelloEnvelope(1000));

    const msg1 = (await bob.encryptTextMessage("m1", 1001)).envelope;
    const msg2 = (await bob.encryptTextMessage("m2", 1002)).envelope;
    const msg3 = (await bob.encryptTextMessage("m3", 1003)).envelope;

    expect((await alice.handleIncomingEnvelope(msg1)).action).toBe("text");
    expect((await alice.handleIncomingEnvelope(msg2)).action).toBe("text");
    expect((await alice.handleIncomingEnvelope(msg2)).action).toBe("dropped");
    expect((await alice.handleIncomingEnvelope(msg3)).action).toBe("text");

    expect((await alice.handleIncomingEnvelope(msg2)).action).toBe("dropped");
    expect((await alice.handleIncomingEnvelope(msg1)).action).toBe("text");
  });

  it("key change blocks the peer, stores latest valid pending hello, and keeps the old keys", async () => {
    const alice = await createTestSession("room-1", "alice");
    const bobOriginal = await createTestSession("room-1", "bob");
    const bobNew1 = await createTestSession("room-1", "bob");
    const bobNew2 = await createTestSession("room-1", "bob");

    await alice.handleIncomingEnvelope(
      await bobOriginal.createHelloEnvelope(1000),
    );
    const originalPinned = alice.getKeybook().get("bob");
    expect(originalPinned).toBeDefined();
    expect(alice.isPeerBlocked("bob")).toBe(false);

    const changeResult1 = await alice.handleIncomingEnvelope(
      await bobNew1.createHelloEnvelope(2000),
    );
    expect(changeResult1.action).toBe("key-changed");
    expect(alice.isPeerBlocked("bob")).toBe(true);
    expect(alice.getPendingKeyChange("bob")?.rsaSpkiB64).toBe(
      bobNew1.rsaSpkiB64,
    );

    const invalidHello = await bobNew2.createHelloEnvelope(2500);
    invalidHello.sig = "AAAA";
    expect(await alice.handleIncomingEnvelope(invalidHello)).toEqual({
      action: "dropped",
      reason: "invalid-hello",
    });
    expect(alice.getPendingKeyChange("bob")?.rsaSpkiB64).toBe(
      bobNew1.rsaSpkiB64,
    );

    await alice.handleIncomingEnvelope(await bobNew2.createHelloEnvelope(3000));
    expect(alice.getPendingKeyChange("bob")?.rsaSpkiB64).toBe(
      bobNew2.rsaSpkiB64,
    );

    expect(alice.getKeybook().get("bob")?.rsaSpkiB64).toBe(
      originalPinned?.rsaSpkiB64,
    );
    expect(alice.getKeybook().get("bob")?.ecdsaSpkiB64).toBe(
      originalPinned?.ecdsaSpkiB64,
    );
  });

  it("messages to and from a blocked peer are not sent or accepted", async () => {
    const alice = await createTestSession("room-1", "alice");
    const bob = await createTestSession("room-1", "bob");
    const carol = await createTestSession("room-1", "carol");
    const carolNew = await createTestSession("room-1", "carol");

    await alice.handleIncomingEnvelope(await bob.createHelloEnvelope(1000));
    await bob.handleIncomingEnvelope(await alice.createHelloEnvelope(1000));
    await alice.handleIncomingEnvelope(await carol.createHelloEnvelope(1000));
    await carol.handleIncomingEnvelope(await alice.createHelloEnvelope(1000));

    await alice.handleIncomingEnvelope(await carolNew.createHelloEnvelope(2000));
    expect(alice.isPeerBlocked("carol")).toBe(true);

    const encrypted = await alice.encryptTextMessage("Hello Bob only", 2001);
    expect(encrypted.recipientCount).toBe(1);
    expect(encrypted.excludedBlockedPeers).toEqual(["carol"]);
    expect(Object.hasOwn(encrypted.envelope.wrappedKeys, "bob")).toBe(true);
    expect(Object.hasOwn(encrypted.envelope.wrappedKeys, "carol")).toBe(false);

    const carolMsgOldKeys = await carol.encryptTextMessage("still me", 2002);
    expect(await alice.handleIncomingEnvelope(carolMsgOldKeys.envelope)).toEqual({
      action: "dropped",
      reason: "peer-blocked",
    });

    const bobMsg = await bob.encryptTextMessage("hi alice", 2003);
    expect(await alice.handleIncomingEnvelope(bobMsg.envelope)).toEqual({
      action: "text",
      from: "bob",
      text: "hi alice",
      ts: 2003,
    });
  });

  it("acceptKeyChange restores messaging with the new keys and clears verified", async () => {
    const alice = await createTestSession("room-1", "alice");
    const bobOld = await createTestSession("room-1", "bob");
    const bobNew = await createTestSession("room-1", "bob");

    await alice.handleIncomingEnvelope(await bobOld.createHelloEnvelope(1000));
    expect(await alice.markVerified("bob")).toBe(true);
    expect(await alice.isVerified("bob")).toBe(true);

    await alice.handleIncomingEnvelope(await bobNew.createHelloEnvelope(2000));
    expect(alice.isPeerBlocked("bob")).toBe(true);

    const shouldSendHello = alice.acceptKeyChange("bob");
    expect(shouldSendHello).toBe(true);
    expect(alice.isPeerBlocked("bob")).toBe(false);
    expect(alice.getPendingKeyChange("bob")).toBeUndefined();
    expect(alice.getKeybook().get("bob")?.rsaSpkiB64).toBe(bobNew.rsaSpkiB64);

    expect(await alice.isVerified("bob")).toBe(false);

    const aliceHelloForNewBob = await alice.createHelloEnvelope(2001);
    const bobPinRes = await bobNew.handleIncomingEnvelope(aliceHelloForNewBob);
    expect(bobPinRes).toEqual({
      action: "peer-pinned",
      userId: "alice",
      shouldReplyHello: true,
    });

    const fromAlice = await alice.encryptTextMessage("Welcome back", 2002);
    expect(fromAlice.recipientCount).toBe(1);
    expect(fromAlice.excludedBlockedPeers).toEqual([]);
    expect(await bobNew.handleIncomingEnvelope(fromAlice.envelope)).toEqual({
      action: "text",
      from: "alice",
      text: "Welcome back",
      ts: 2002,
    });

    const fromBobNew = await bobNew.encryptTextMessage("Thanks!", 2003);
    expect(await alice.handleIncomingEnvelope(fromBobNew.envelope)).toEqual({
      action: "text",
      from: "bob",
      text: "Thanks!",
      ts: 2003,
    });
  });

  it("rejectKeyChange keeps the old keys and rejects messages signed with new keys", async () => {
    const alice = await createTestSession("room-1", "alice");
    const bobOld = await createTestSession("room-1", "bob");
    const bobImpostor = await createTestSession("room-1", "bob");

    await alice.handleIncomingEnvelope(await bobOld.createHelloEnvelope(1000));
    await bobOld.handleIncomingEnvelope(await alice.createHelloEnvelope(1000));
    await bobImpostor.handleIncomingEnvelope(
      await alice.createHelloEnvelope(1000),
    );

    await alice.handleIncomingEnvelope(
      await bobImpostor.createHelloEnvelope(2000),
    );
    expect(alice.isPeerBlocked("bob")).toBe(true);

    expect(alice.rejectKeyChange("bob")).toBe(true);
    expect(alice.isPeerBlocked("bob")).toBe(false);
    expect(alice.getPendingKeyChange("bob")).toBeUndefined();
    expect(alice.getKeybook().get("bob")?.rsaSpkiB64).toBe(bobOld.rsaSpkiB64);

    const fromNewKeys = await bobImpostor.encryptTextMessage("trust me", 2001);
    expect(await alice.handleIncomingEnvelope(fromNewKeys.envelope)).toEqual({
      action: "dropped",
      reason: "invalid-signature",
    });

    const fromOldKeys = await bobOld.encryptTextMessage("still original", 2002);
    expect(await alice.handleIncomingEnvelope(fromOldKeys.envelope)).toEqual({
      action: "text",
      from: "bob",
      text: "still original",
      ts: 2002,
    });
  });

  it("a simulated server swapping a peer's key triggers the block", async () => {
    const alice = await createTestSession("room-1", "alice");
    const bob = await createTestSession("room-1", "bob");
    const mitmServerKeys = await createTestSession("room-1", "bob");

    await alice.handleIncomingEnvelope(await bob.createHelloEnvelope(1000));
    expect(alice.isPeerBlocked("bob")).toBe(false);

    const swappedHello = await buildHello({
      roomId: "room-1",
      from: "bob",
      displayName: "bob",
      rsaPublicKeySpki: mitmServerKeys.rsaSpkiB64,
      ecdsaPublicKeySpki: mitmServerKeys.ecdsaSpkiB64,
      signingPrivateKey: mitmServerKeys.ecdsaKeyPair.privateKey,
      ts: 2000,
    });

    const result = await alice.handleIncomingEnvelope(swappedHello);
    expect(result.action).toBe("key-changed");
    expect(alice.isPeerBlocked("bob")).toBe(true);
    expect(alice.getKeybook().get("bob")?.rsaSpkiB64).toBe(bob.rsaSpkiB64);
    expect(alice.getPendingKeyChange("bob")?.rsaSpkiB64).toBe(
      mitmServerKeys.rsaSpkiB64,
    );
  });

  it("persists verified fingerprints and pinned peers via vault callbacks without touching localStorage", async () => {
    const setItemSpy = vi.fn();
    vi.stubGlobal("localStorage", {
      setItem: setItemSpy,
      getItem: vi.fn(),
      removeItem: vi.fn(),
    });

    const onPinnedPeersChange = vi.fn();
    const onVerifiedFingerprintsChange = vi.fn();
    const onReplayCacheChange = vi.fn();

    const aliceId = await createTestIdentity();
    const alice = await SessionStore.fromIdentity({
      roomId: "room-1",
      userId: "alice",
      identity: aliceId,
      callbacks: {
        onPinnedPeersChange,
        onVerifiedFingerprintsChange,
        onReplayCacheChange,
      },
    });
    const bob = await createTestSession("room-1", "bob");

    await alice.handleIncomingEnvelope(await bob.createHelloEnvelope(1000));
    expect(onPinnedPeersChange).toHaveBeenCalledTimes(1);
    expect(onReplayCacheChange).toHaveBeenCalledTimes(1);

    expect(await alice.isVerified("bob")).toBe(false);
    expect(await alice.markVerified("bob")).toBe(true);
    expect(await alice.isVerified("bob")).toBe(true);
    expect(setItemSpy).not.toHaveBeenCalled();

    const expectedFp = await computeSafetyFingerprint(
      alice.getMyIdentityKeys(),
      { rsaSpkiB64: bob.rsaSpkiB64, ecdsaSpkiB64: bob.ecdsaSpkiB64 },
    );
    expect(onVerifiedFingerprintsChange).toHaveBeenCalledWith({
      bob: expectedFp.hex,
    });

    // Restore into a new SessionStore instance with the same identity & exported vault data
    const restored = await SessionStore.fromIdentity({
      roomId: "room-2",
      userId: "alice",
      identity: aliceId,
      pinnedPeers: alice.exportPinnedPeers(),
      verifiedFingerprints: alice.exportVerifiedFingerprints(),
      replayCache: alice.exportReplayCache(),
    });
    expect(await restored.isVerified("bob")).toBe(true);

    vi.unstubAllGlobals();
  });

  it("shares peer keys, verification status, and key-change blocks between a dm room and a group room", async () => {
    const aliceId = await createTestIdentity();
    const bobId = await createTestIdentity();
    const bobNewId = await createTestIdentity();

    const aliceRegistry = await PeerRegistry.fromIdentity({
      userId: "alice",
      identity: aliceId,
    });
    const aliceDm = await SessionStore.fromIdentity({
      roomId: "dm:alice:bob",
      userId: "alice",
      identity: aliceId,
      peerRegistry: aliceRegistry,
    });
    const aliceGroup = await SessionStore.fromIdentity({
      roomId: "group-1",
      userId: "alice",
      identity: aliceId,
      peerRegistry: aliceRegistry,
    });

    const bobDm = await SessionStore.fromIdentity({
      roomId: "dm:alice:bob",
      userId: "bob",
      identity: bobId,
    });
    const bobNewGroup = await SessionStore.fromIdentity({
      roomId: "group-1",
      userId: "bob",
      identity: bobNewId,
    });

    // Pin and verify Bob inside the DM room.
    await aliceDm.handleIncomingEnvelope(await bobDm.createHelloEnvelope(1000));
    expect(await aliceDm.markVerified("bob")).toBe(true);

    // The group room immediately sees Bob as pinned and verified.
    expect(aliceGroup.getKeybook().has("bob")).toBe(true);
    expect(await aliceGroup.isVerified("bob")).toBe(true);

    // Bob's key changes in the group room -> blocked in BOTH group and DM rooms.
    const changeRes = await aliceGroup.handleIncomingEnvelope(
      await bobNewGroup.createHelloEnvelope(2000),
    );
    expect(changeRes.action).toBe("key-changed");
    expect(aliceGroup.isPeerBlocked("bob")).toBe(true);
    expect(aliceDm.isPeerBlocked("bob")).toBe(true);

    // Accepting the key change in DM unblocks both rooms and clears verification.
    expect(aliceDm.acceptKeyChange("bob")).toBe(true);
    expect(aliceGroup.isPeerBlocked("bob")).toBe(false);
    expect(await aliceGroup.isVerified("bob")).toBe(false);
    expect(aliceGroup.getKeybook().get("bob")?.rsaSpkiB64).toBe(
      bobNewId.rsaSpkiB64,
    );
  });

  it("triggers blocked state when an unpinned contact hello differs from directoryKeys", async () => {
    const aliceId = await createTestIdentity();
    const bobRealId = await createTestIdentity();
    const bobDirectoryFakeId = await createTestIdentity();

    const registry = await PeerRegistry.fromIdentity({
      userId: "alice",
      identity: aliceId,
      contacts: [
        {
          username: "bob",
          directoryKeys: {
            rsaSpkiB64: bobDirectoryFakeId.rsaSpkiB64,
            ecdsaSpkiB64: bobDirectoryFakeId.ecdsaSpkiB64,
          },
          addedAt: 1000,
        },
      ],
    });

    const bobRealHello = await buildHello({
      roomId: "dm:alice:bob",
      from: "bob",
      displayName: "bob",
      rsaPublicKeySpki: bobRealId.rsaSpkiB64,
      ecdsaPublicKeySpki: bobRealId.ecdsaSpkiB64,
      signingPrivateKey: bobRealId.ecdsaKeyPair.privateKey,
      ts: 1500,
    });

    const res = await registry.handleIncomingEnvelope(bobRealHello);
    expect(res.action).toBe("key-changed");
    if (res.action === "key-changed") {
      expect(res.event.reason).toBe("directory-mismatch");
    }
    expect(registry.isPeerBlocked("bob")).toBe(true);
    expect(registry.getPendingKeyChange("bob")?.reason).toBe(
      "directory-mismatch",
    );

    const oldFp = await registry.getPeerFingerprint("bob");
    const newFp = await registry.getPendingKeyChangeFingerprint("bob");
    expect(oldFp).not.toBeNull();
    expect(newFp).not.toBeNull();
    expect(oldFp?.hex).not.toBe(newFp?.hex);

    // Accepting the hello keys pins them and unblocks Bob.
    expect(registry.acceptKeyChange("bob")).toBe(true);
    expect(registry.isPeerBlocked("bob")).toBe(false);
    expect(registry.getKeybook().get("bob")?.rsaSpkiB64).toBe(
      bobRealId.rsaSpkiB64,
    );
  });
});
