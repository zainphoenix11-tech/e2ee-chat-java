import {
  buildHello,
  computeSafetyFingerprint,
  encryptForRecipients,
  importRsaPublicKeySpki,
  importSigningPublicKeySpki,
  openEnvelope,
  parseAndVerifyHello,
  verifyEnvelopeSignature,
  type IdentityPublicKeys,
  type SafetyFingerprint,
  type TextPayload,
} from "../crypto/index.ts";
import {
  validateCodepadPayload,
  type CodepadPayload,
} from "../features/collab/codepad.ts";
import {
  MAX_WHITEBOARD_MESSAGE_BYTES,
  validateWhiteboardPayload,
  type WhiteboardPayload,
} from "../features/collab/whiteboard.ts";
import type { FileChunkPayload } from "../features/files/fileSharing.ts";
import type { WireEnvelope } from "../net/types.ts";
import type {
  DirectoryKeys,
  PinnedPeersMap,
  StoredContact,
  StoredIdentity,
  VerifiedFingerprintsMap,
} from "../storage/index.ts";

export const MAX_REPLAY_SIGNATURES = 2000;

export type KeyChangeReason = "key-changed" | "directory-mismatch";

export interface PeerKeys {
  displayName: string;
  rsaPublicKey: CryptoKey;
  ecdsaPublicKey: CryptoKey;
  rsaSpkiB64: string;
  ecdsaSpkiB64: string;
}

export interface PendingKeyChange {
  userId: string;
  displayName: string;
  reason: KeyChangeReason;
  rsaPublicKey: CryptoKey;
  ecdsaPublicKey: CryptoKey;
  rsaSpkiB64: string;
  ecdsaSpkiB64: string;
  expectedRsaSpkiB64: string;
  expectedEcdsaSpkiB64: string;
  expectedRsaPublicKey?: CryptoKey;
  expectedEcdsaPublicKey?: CryptoKey;
  ts: number;
}

export interface KeyChangedEvent {
  userId: string;
  reason: KeyChangeReason;
  ts: number;
  expectedRsaSpkiB64: string;
  receivedRsaSpkiB64: string;
  expectedEcdsaSpkiB64: string;
  receivedEcdsaSpkiB64: string;
}

export interface KeySharePayload {
  vaultId: string;
  shareIndex: number;
  threshold: number;
  total: number;
  shareHex: string;
}

export type RegistryIncomingEnvelopeResult =
  | {
      action: "peer-pinned";
      roomId: string;
      userId: string;
      shouldReplyHello: boolean;
    }
  | {
      action: "peer-already-pinned";
      roomId: string;
      userId: string;
    }
  | {
      action: "key-changed";
      roomId: string;
      event: KeyChangedEvent;
    }
  | {
      action: "text";
      roomId: string;
      from: string;
      text: string;
      ts: number;
      expiresAt?: number;
    }
  | {
      action: "key-share";
      roomId: string;
      from: string;
      ts: number;
      keyShare: KeySharePayload;
    }
  | {
      action: "file-chunk";
      roomId: string;
      from: string;
      ts: number;
      chunk: unknown;
    }
  | {
      action: "whiteboard";
      roomId: string;
      from: string;
      ts: number;
      payload: WhiteboardPayload;
    }
  | {
      action: "codepad";
      roomId: string;
      from: string;
      ts: number;
      payload: CodepadPayload;
    }
  | {
      action: "dropped";
      roomId: string;
      reason:
        | "wrong-room-or-version"
        | "invalid-hello"
        | "unknown-sender"
        | "peer-blocked"
        | "invalid-signature"
        | "replay"
        | "expired"
        | "decrypt-failed"
        | "unsupported-type";
    }
  | {
      action: "ignored";
      roomId: string;
    };

export interface PeerRegistryCallbacks {
  onPinnedPeersChange?: (peers: PinnedPeersMap) => void;
  onVerifiedFingerprintsChange?: (verified: VerifiedFingerprintsMap) => void;
  onReplayCacheChange?: (signatures: string[]) => void;
}

export interface PeerRegistryFromIdentityParams {
  userId: string;
  identity: StoredIdentity;
  pinnedPeers?: PinnedPeersMap;
  verifiedFingerprints?: VerifiedFingerprintsMap;
  replayCache?: readonly string[];
  contacts?: readonly StoredContact[];
  maxReplaySignatures?: number;
  callbacks?: PeerRegistryCallbacks;
}

interface PeerRegistryInit {
  userId: string;
  rsaKeyPair: CryptoKeyPair;
  ecdsaKeyPair: CryptoKeyPair;
  rsaSpkiB64: string;
  ecdsaSpkiB64: string;
  maxReplaySignatures: number;
  callbacks: PeerRegistryCallbacks;
}

/**
 * Account-wide E2EE peer trust registry and global replay-protection cache.
 *
 * Security invariants:
 * - Pinned peer keys, verified fingerprints, pending key changes, and blocked
 *   states are indexed by canonical peer username and shared across ALL rooms
 *   (both 1:1 DMs and group rooms).
 * - Directory keys returned by the server for contacts are stored only for
 *   mismatch detection and are never blindly trusted or marked verified before
 *   the peer's signed `"hello"` is received and verified.
 * - Replay protection (`seenSig`) is global across the account (last 2,000
 *   signatures) so frames cannot be replayed across rooms.
 */
export class PeerRegistry {
  readonly userId: string;
  readonly rsaKeyPair: CryptoKeyPair;
  readonly ecdsaKeyPair: CryptoKeyPair;
  readonly rsaSpkiB64: string;
  readonly ecdsaSpkiB64: string;

  private readonly maxReplaySignatures: number;
  private readonly callbacks: PeerRegistryCallbacks;
  private readonly keybook = new Map<string, PeerKeys>();
  private readonly verifiedFingerprints = new Map<string, string>();
  private readonly pendingKeyChanges = new Map<string, PendingKeyChange>();
  private readonly blockedPeers = new Set<string>();
  private readonly directoryKeysByPeer = new Map<string, DirectoryKeys>();
  private readonly keyChangedEvents: KeyChangedEvent[] = [];
  private readonly seenSigQueue: string[] = [];
  private readonly seenSigSet = new Set<string>();

  private constructor(init: PeerRegistryInit) {
    this.userId = init.userId;
    this.rsaKeyPair = init.rsaKeyPair;
    this.ecdsaKeyPair = init.ecdsaKeyPair;
    this.rsaSpkiB64 = init.rsaSpkiB64;
    this.ecdsaSpkiB64 = init.ecdsaSpkiB64;
    this.maxReplaySignatures = init.maxReplaySignatures;
    this.callbacks = init.callbacks;
  }

  static async fromIdentity(
    params: PeerRegistryFromIdentityParams,
  ): Promise<PeerRegistry> {
    const registry = new PeerRegistry({
      userId: params.userId,
      rsaKeyPair: params.identity.rsaKeyPair,
      ecdsaKeyPair: params.identity.ecdsaKeyPair,
      rsaSpkiB64: params.identity.rsaSpkiB64,
      ecdsaSpkiB64: params.identity.ecdsaSpkiB64,
      maxReplaySignatures:
        params.maxReplaySignatures ?? MAX_REPLAY_SIGNATURES,
      callbacks: params.callbacks ?? {},
    });

    if (params.pinnedPeers) {
      const entries = Object.entries(params.pinnedPeers);
      await Promise.all(
        entries.map(async ([peerId, record]) => {
          try {
            const [rsaPublicKey, ecdsaPublicKey] = await Promise.all([
              importRsaPublicKeySpki(record.rsaSpkiB64),
              importSigningPublicKeySpki(record.ecdsaSpkiB64),
            ]);
            registry.keybook.set(peerId, {
              displayName: record.displayName,
              rsaPublicKey,
              ecdsaPublicKey,
              rsaSpkiB64: record.rsaSpkiB64,
              ecdsaSpkiB64: record.ecdsaSpkiB64,
            });
          } catch {
            // Skip malformed SPKI entries rather than failing vault unlock.
          }
        }),
      );
    }

    if (params.verifiedFingerprints) {
      for (const [peerId, hex] of Object.entries(params.verifiedFingerprints)) {
        if (typeof hex === "string" && hex.length > 0) {
          registry.verifiedFingerprints.set(peerId, hex);
        }
      }
    }

    if (params.replayCache && registry.maxReplaySignatures > 0) {
      const trimmed = params.replayCache.slice(-registry.maxReplaySignatures);
      for (const sig of trimmed) {
        if (!registry.seenSigSet.has(sig)) {
          registry.seenSigQueue.push(sig);
          registry.seenSigSet.add(sig);
        }
      }
    }

    if (params.contacts) {
      registry.syncContactsDirectoryKeys(params.contacts);
    }

    return registry;
  }

  syncContactsDirectoryKeys(contacts: readonly StoredContact[]): void {
    this.directoryKeysByPeer.clear();
    for (const contact of contacts) {
      this.directoryKeysByPeer.set(contact.username.toLowerCase(), {
        rsaSpkiB64: contact.directoryKeys.rsaSpkiB64,
        ecdsaSpkiB64: contact.directoryKeys.ecdsaSpkiB64,
      });
    }
  }

  setContactDirectoryKeys(username: string, directoryKeys: DirectoryKeys): void {
    this.directoryKeysByPeer.set(username.toLowerCase(), {
      rsaSpkiB64: directoryKeys.rsaSpkiB64,
      ecdsaSpkiB64: directoryKeys.ecdsaSpkiB64,
    });
  }

  removeContactDirectoryKeys(username: string): void {
    this.directoryKeysByPeer.delete(username.toLowerCase());
  }

  getMyIdentityKeys(): IdentityPublicKeys {
    return {
      rsaSpkiB64: this.rsaSpkiB64,
      ecdsaSpkiB64: this.ecdsaSpkiB64,
    };
  }

  getKeybook(): ReadonlyMap<string, PeerKeys> {
    return this.keybook;
  }

  exportPinnedPeers(): PinnedPeersMap {
    const out: PinnedPeersMap = {};
    for (const [peerId, keys] of this.keybook.entries()) {
      out[peerId] = {
        displayName: keys.displayName,
        rsaSpkiB64: keys.rsaSpkiB64,
        ecdsaSpkiB64: keys.ecdsaSpkiB64,
      };
    }
    return out;
  }

  exportVerifiedFingerprints(): VerifiedFingerprintsMap {
    return Object.fromEntries(this.verifiedFingerprints.entries());
  }

  exportReplayCache(): string[] {
    return [...this.seenSigQueue];
  }

  getKeyChangedEvents(): readonly KeyChangedEvent[] {
    return this.keyChangedEvents;
  }

  isPeerBlocked(userId: string): boolean {
    return this.blockedPeers.has(userId);
  }

  getBlockedPeers(): ReadonlySet<string> {
    return this.blockedPeers;
  }

  getPendingKeyChange(userId: string): PendingKeyChange | undefined {
    return this.pendingKeyChanges.get(userId);
  }

  getPendingKeyChanges(): ReadonlyMap<string, PendingKeyChange> {
    return this.pendingKeyChanges;
  }

  /**
   * Computes the safety fingerprint between this account and the peer's
   * currently trusted keys (pinned keybook entry, or expected directoryKeys
   * when an unpinned contact has a pending directory mismatch).
   */
  async getPeerFingerprint(userId: string): Promise<SafetyFingerprint | null> {
    const peer = this.keybook.get(userId);
    if (peer) {
      return computeSafetyFingerprint(this.getMyIdentityKeys(), {
        rsaSpkiB64: peer.rsaSpkiB64,
        ecdsaSpkiB64: peer.ecdsaSpkiB64,
      });
    }

    const pending = this.pendingKeyChanges.get(userId);
    if (pending) {
      return computeSafetyFingerprint(this.getMyIdentityKeys(), {
        rsaSpkiB64: pending.expectedRsaSpkiB64,
        ecdsaSpkiB64: pending.expectedEcdsaSpkiB64,
      });
    }

    return null;
  }

  async getPendingKeyChangeFingerprint(
    userId: string,
  ): Promise<SafetyFingerprint | null> {
    const pending = this.pendingKeyChanges.get(userId);
    if (!pending) {
      return null;
    }
    return computeSafetyFingerprint(this.getMyIdentityKeys(), {
      rsaSpkiB64: pending.rsaSpkiB64,
      ecdsaSpkiB64: pending.ecdsaSpkiB64,
    });
  }

  async markVerified(userId: string): Promise<boolean> {
    if (!this.keybook.has(userId) || this.blockedPeers.has(userId)) {
      return false;
    }
    const fp = await this.getPeerFingerprint(userId);
    if (!fp) {
      return false;
    }
    this.verifiedFingerprints.set(userId, fp.hex);
    this.callbacks.onVerifiedFingerprintsChange?.(
      this.exportVerifiedFingerprints(),
    );
    return true;
  }

  async isVerified(userId: string): Promise<boolean> {
    if (!this.keybook.has(userId)) {
      return false;
    }
    const fp = await this.getPeerFingerprint(userId);
    if (!fp) {
      return false;
    }
    const stored = this.verifiedFingerprints.get(userId);
    return stored !== undefined && stored === fp.hex;
  }

  acceptKeyChange(userId: string): boolean {
    const pending = this.pendingKeyChanges.get(userId);
    if (!pending) {
      return false;
    }

    this.keybook.set(userId, {
      displayName: pending.displayName,
      rsaPublicKey: pending.rsaPublicKey,
      ecdsaPublicKey: pending.ecdsaPublicKey,
      rsaSpkiB64: pending.rsaSpkiB64,
      ecdsaSpkiB64: pending.ecdsaSpkiB64,
    });
    this.pendingKeyChanges.delete(userId);
    this.blockedPeers.delete(userId);
    this.verifiedFingerprints.delete(userId);
    this.callbacks.onPinnedPeersChange?.(this.exportPinnedPeers());
    this.callbacks.onVerifiedFingerprintsChange?.(
      this.exportVerifiedFingerprints(),
    );
    return true;
  }

  rejectKeyChange(userId: string): boolean {
    const pending = this.pendingKeyChanges.get(userId);
    const hadPending = pending !== undefined || this.blockedPeers.has(userId);
    if (!hadPending) {
      return false;
    }

    // If an unpinned contact triggered a directory mismatch and the user chose
    // "Keep old key", pin the directory's keys so mismatched hello frames stay
    // rejected and the kept fingerprint can be inspected/verified.
    if (
      !this.keybook.has(userId) &&
      pending?.expectedRsaPublicKey &&
      pending?.expectedEcdsaPublicKey
    ) {
      this.keybook.set(userId, {
        displayName: pending.displayName,
        rsaPublicKey: pending.expectedRsaPublicKey,
        ecdsaPublicKey: pending.expectedEcdsaPublicKey,
        rsaSpkiB64: pending.expectedRsaSpkiB64,
        ecdsaSpkiB64: pending.expectedEcdsaSpkiB64,
      });
      this.callbacks.onPinnedPeersChange?.(this.exportPinnedPeers());
    }

    this.pendingKeyChanges.delete(userId);
    this.blockedPeers.delete(userId);
    return true;
  }

  async createHelloEnvelope(roomId: string, ts?: number): Promise<WireEnvelope> {
    return buildHello({
      roomId,
      from: this.userId,
      displayName: this.userId,
      rsaPublicKeySpki: this.rsaSpkiB64,
      ecdsaPublicKeySpki: this.ecdsaSpkiB64,
      signingPrivateKey: this.ecdsaKeyPair.privateKey,
      ts,
    });
  }

  private resolveRoomRecipients(recipientUserIds?: ReadonlySet<string>): {
    recipientRsaPublicKeys: Record<string, CryptoKey>;
    excludedBlockedPeers: string[];
  } {
    const recipientRsaPublicKeys: Record<string, CryptoKey> = {};
    const excludedBlockedPeers: string[] = [];

    for (const [peerId, peerKeys] of this.keybook.entries()) {
      if (recipientUserIds && !recipientUserIds.has(peerId)) {
        continue;
      }
      if (this.blockedPeers.has(peerId)) {
        excludedBlockedPeers.push(peerId);
        continue;
      }
      recipientRsaPublicKeys[peerId] = peerKeys.rsaPublicKey;
    }

    // Also include blocked contacts that were not pinned yet (e.g. unpinned
    // directory-mismatch peers) in excludedBlockedPeers when targeted.
    if (recipientUserIds) {
      for (const peerId of recipientUserIds) {
        if (
          !this.keybook.has(peerId) &&
          this.blockedPeers.has(peerId) &&
          !excludedBlockedPeers.includes(peerId)
        ) {
          excludedBlockedPeers.push(peerId);
        }
      }
    } else {
      for (const peerId of this.blockedPeers) {
        if (!this.keybook.has(peerId)) {
          excludedBlockedPeers.push(peerId);
        }
      }
    }

    return { recipientRsaPublicKeys, excludedBlockedPeers };
  }

  async encryptTextMessage(
    roomId: string,
    text: string,
    ts?: number,
    recipientUserIds?: ReadonlySet<string>,
    expiresAt?: number,
  ): Promise<{
    envelope: WireEnvelope;
    recipientCount: number;
    excludedBlockedPeers: string[];
  }> {
    const { recipientRsaPublicKeys, excludedBlockedPeers } =
      this.resolveRoomRecipients(recipientUserIds);
    const recipientCount = Object.keys(recipientRsaPublicKeys).length;
    const envelope = await encryptForRecipients(
      { text } satisfies TextPayload,
      "text",
      recipientRsaPublicKeys,
      this.ecdsaKeyPair.privateKey,
      {
        roomId,
        from: this.userId,
        ts,
        ...(expiresAt !== undefined ? { expiresAt } : {}),
      },
    );

    return { envelope, recipientCount, excludedBlockedPeers };
  }

  /**
   * Encrypts a `"whiteboard"` payload using the same per-room hybrid
   * encryption and blocked-peer exclusion as text messages. Never carries `expiresAt`.
   */
  async encryptWhiteboardMessage(
    roomId: string,
    payload: WhiteboardPayload,
    ts?: number,
    recipientUserIds?: ReadonlySet<string>,
  ): Promise<{
    envelope: WireEnvelope;
    recipientCount: number;
    excludedBlockedPeers: string[];
  }> {
    const { recipientRsaPublicKeys, excludedBlockedPeers } =
      this.resolveRoomRecipients(recipientUserIds);
    const recipientCount = Object.keys(recipientRsaPublicKeys).length;
    const envelope = await encryptForRecipients(
      payload,
      "whiteboard",
      recipientRsaPublicKeys,
      this.ecdsaKeyPair.privateKey,
      {
        roomId,
        from: this.userId,
        ts,
      },
    );

    return { envelope, recipientCount, excludedBlockedPeers };
  }

  /**
   * Encrypts a `"codepad"` payload using the same per-room hybrid encryption
   * and blocked-peer exclusion as text messages. Never carries `expiresAt`.
   */
  async encryptCodepadMessage(
    roomId: string,
    payload: CodepadPayload,
    ts?: number,
    recipientUserIds?: ReadonlySet<string>,
  ): Promise<{
    envelope: WireEnvelope;
    recipientCount: number;
    excludedBlockedPeers: string[];
  }> {
    const { recipientRsaPublicKeys, excludedBlockedPeers } =
      this.resolveRoomRecipients(recipientUserIds);
    const recipientCount = Object.keys(recipientRsaPublicKeys).length;
    const envelope = await encryptForRecipients(
      payload,
      "codepad",
      recipientRsaPublicKeys,
      this.ecdsaKeyPair.privateKey,
      {
        roomId,
        from: this.userId,
        ts,
      },
    );

    return { envelope, recipientCount, excludedBlockedPeers };
  }

  /**
   * Encrypts a Shamir `"key-share"` payload for ONLY a single contact (`recipientUserId`).
   * Per ARCHITECTURE.md, `wrappedKeys` contains strictly that single recipient.
   */
  async encryptKeyShareEnvelope(
    roomId: string,
    recipientUserId: string,
    payload: KeySharePayload,
    ts?: number,
  ): Promise<WireEnvelope> {
    if (this.blockedPeers.has(recipientUserId)) {
      throw new Error(
        `Cannot send key share to ${recipientUserId}: peer key changed and is blocked.`,
      );
    }
    const peerKeys = this.keybook.get(recipientUserId);
    if (!peerKeys) {
      throw new Error(
        `Cannot send key share to ${recipientUserId}: peer public keys are not pinned yet.`,
      );
    }

    return encryptForRecipients(
      payload,
      "key-share",
      { [recipientUserId]: peerKeys.rsaPublicKey },
      this.ecdsaKeyPair.privateKey,
      {
        roomId,
        from: this.userId,
        ts,
      },
    );
  }

  /**
   * Encrypts a single `"file-chunk"` payload for the direct-chat contact
   * (`recipientUserId`), using a fresh AES-256-GCM key + 12B IV and ECDSA sig.
   */
  async encryptFileChunkEnvelope(
    roomId: string,
    recipientUserId: string,
    payload: FileChunkPayload,
    ts?: number,
  ): Promise<WireEnvelope> {
    if (this.blockedPeers.has(recipientUserId)) {
      throw new Error(
        `Cannot send file to ${recipientUserId}: peer key changed and is blocked.`,
      );
    }
    const peerKeys = this.keybook.get(recipientUserId);
    if (!peerKeys) {
      throw new Error(
        `Cannot send file to ${recipientUserId}: peer public keys are not pinned yet.`,
      );
    }

    return encryptForRecipients(
      payload,
      "file-chunk",
      { [recipientUserId]: peerKeys.rsaPublicKey },
      this.ecdsaKeyPair.privateKey,
      {
        roomId,
        from: this.userId,
        ts,
      },
    );
  }

  async handleIncomingEnvelope(
    envelope: WireEnvelope,
    expectedRoomId?: string,
  ): Promise<RegistryIncomingEnvelopeResult> {
    const roomId = typeof envelope.roomId === "string" ? envelope.roomId : "";
    if (
      envelope.v !== 1 ||
      roomId.length === 0 ||
      (expectedRoomId !== undefined && roomId !== expectedRoomId)
    ) {
      return { action: "dropped", roomId, reason: "wrong-room-or-version" };
    }

    if (envelope.type === "hello") {
      return this.handleHello(envelope);
    }

    if (this.blockedPeers.has(envelope.from)) {
      return { action: "dropped", roomId, reason: "peer-blocked" };
    }

    const peer = this.keybook.get(envelope.from);
    if (!peer) {
      return { action: "dropped", roomId, reason: "unknown-sender" };
    }

    const sigValid = await verifyEnvelopeSignature(
      envelope,
      peer.ecdsaPublicKey,
    );
    if (!sigValid) {
      return { action: "dropped", roomId, reason: "invalid-signature" };
    }

    if (this.seenSigSet.has(envelope.sig)) {
      return { action: "dropped", roomId, reason: "replay" };
    }
    this.rememberSignature(envelope.sig);

    if (envelope.type === "key-share") {
      const payload = await openEnvelope<KeySharePayload>(
        envelope,
        peer.ecdsaPublicKey,
        this.rsaKeyPair.privateKey,
        this.userId,
      );
      if (
        payload === null ||
        typeof payload !== "object" ||
        typeof payload.vaultId !== "string" ||
        payload.vaultId.length === 0 ||
        typeof payload.shareIndex !== "number" ||
        !Number.isInteger(payload.shareIndex) ||
        payload.shareIndex < 1 ||
        payload.shareIndex > 6 ||
        typeof payload.threshold !== "number" ||
        !Number.isInteger(payload.threshold) ||
        payload.threshold < 2 ||
        payload.threshold > 6 ||
        typeof payload.total !== "number" ||
        !Number.isInteger(payload.total) ||
        payload.total < payload.threshold ||
        payload.total > 6 ||
        typeof payload.shareHex !== "string" ||
        !/^[0-9a-fA-F]+$/.test(payload.shareHex)
      ) {
        return { action: "dropped", roomId, reason: "decrypt-failed" };
      }

      return {
        action: "key-share",
        roomId,
        from: envelope.from,
        ts: envelope.ts,
        keyShare: {
          vaultId: payload.vaultId,
          shareIndex: payload.shareIndex,
          threshold: payload.threshold,
          total: payload.total,
          shareHex: payload.shareHex,
        },
      };
    }

    if (envelope.type === "file-chunk") {
      const payload = await openEnvelope<unknown>(
        envelope,
        peer.ecdsaPublicKey,
        this.rsaKeyPair.privateKey,
        this.userId,
      );
      if (payload === null) {
        return { action: "dropped", roomId, reason: "decrypt-failed" };
      }
      return {
        action: "file-chunk",
        roomId,
        from: envelope.from,
        ts: envelope.ts,
        chunk: payload,
      };
    }

    if (envelope.type === "whiteboard") {
      // Collaborative whiteboard messages never carry expiresAt and are capped at 16 KB.
      if (
        envelope.expiresAt !== undefined ||
        Math.floor((envelope.ct.length * 3) / 4) >
          MAX_WHITEBOARD_MESSAGE_BYTES + 32
      ) {
        return { action: "dropped", roomId, reason: "decrypt-failed" };
      }
      const rawPayload = await openEnvelope<unknown>(
        envelope,
        peer.ecdsaPublicKey,
        this.rsaKeyPair.privateKey,
        this.userId,
      );
      const validated = validateWhiteboardPayload(rawPayload);
      if (validated === null) {
        return { action: "dropped", roomId, reason: "decrypt-failed" };
      }
      return {
        action: "whiteboard",
        roomId,
        from: envelope.from,
        ts: envelope.ts,
        payload: validated,
      };
    }

    if (envelope.type === "codepad") {
      // Collaborative code pad messages never carry expiresAt.
      if (envelope.expiresAt !== undefined) {
        return { action: "dropped", roomId, reason: "decrypt-failed" };
      }
      const rawPayload = await openEnvelope<unknown>(
        envelope,
        peer.ecdsaPublicKey,
        this.rsaKeyPair.privateKey,
        this.userId,
      );
      const validated = validateCodepadPayload(rawPayload);
      if (validated === null) {
        return { action: "dropped", roomId, reason: "decrypt-failed" };
      }
      return {
        action: "codepad",
        roomId,
        from: envelope.from,
        ts: envelope.ts,
        payload: validated,
      };
    }

    if (envelope.type !== "text") {
      return { action: "dropped", roomId, reason: "unsupported-type" };
    }

    if (envelope.expiresAt !== undefined) {
      if (
        typeof envelope.expiresAt !== "number" ||
        !Number.isFinite(envelope.expiresAt) ||
        envelope.expiresAt <= Date.now()
      ) {
        return { action: "dropped", roomId, reason: "expired" };
      }
    }

    const payload = await openEnvelope<TextPayload>(
      envelope,
      peer.ecdsaPublicKey,
      this.rsaKeyPair.privateKey,
      this.userId,
    );
    if (
      payload === null ||
      typeof payload !== "object" ||
      typeof payload.text !== "string"
    ) {
      return { action: "dropped", roomId, reason: "decrypt-failed" };
    }

    return {
      action: "text",
      roomId,
      from: envelope.from,
      text: payload.text,
      ts: envelope.ts,
      ...(envelope.expiresAt !== undefined
        ? { expiresAt: envelope.expiresAt }
        : {}),
    };
  }

  private async handleHello(
    envelope: WireEnvelope,
  ): Promise<RegistryIncomingEnvelopeResult> {
    const roomId = envelope.roomId;
    const verified = await parseAndVerifyHello(envelope);
    if (!verified) {
      return { action: "dropped", roomId, reason: "invalid-hello" };
    }

    if (this.seenSigSet.has(envelope.sig)) {
      return { action: "dropped", roomId, reason: "replay" };
    }
    this.rememberSignature(envelope.sig);

    if (envelope.from === this.userId) {
      if (
        verified.rsaPublicKeySpki !== this.rsaSpkiB64 ||
        verified.ecdsaPublicKeySpki !== this.ecdsaSpkiB64
      ) {
        const event: KeyChangedEvent = {
          userId: this.userId,
          reason: "key-changed",
          ts: Date.now(),
          expectedRsaSpkiB64: this.rsaSpkiB64,
          receivedRsaSpkiB64: verified.rsaPublicKeySpki,
          expectedEcdsaSpkiB64: this.ecdsaSpkiB64,
          receivedEcdsaSpkiB64: verified.ecdsaPublicKeySpki,
        };
        this.keyChangedEvents.push(event);
        return { action: "key-changed", roomId, event };
      }
      return { action: "ignored", roomId };
    }

    const existing = this.keybook.get(envelope.from);
    if (!existing) {
      const directoryKeys = this.directoryKeysByPeer.get(envelope.from);
      if (
        directoryKeys &&
        (directoryKeys.rsaSpkiB64 !== verified.rsaPublicKeySpki ||
          directoryKeys.ecdsaSpkiB64 !== verified.ecdsaPublicKeySpki)
      ) {
        let expectedRsaPublicKey: CryptoKey | undefined;
        let expectedEcdsaPublicKey: CryptoKey | undefined;
        try {
          [expectedRsaPublicKey, expectedEcdsaPublicKey] = await Promise.all([
            importRsaPublicKeySpki(directoryKeys.rsaSpkiB64),
            importSigningPublicKeySpki(directoryKeys.ecdsaSpkiB64),
          ]);
        } catch {
          expectedRsaPublicKey = undefined;
          expectedEcdsaPublicKey = undefined;
        }

        this.pendingKeyChanges.set(envelope.from, {
          userId: envelope.from,
          displayName: verified.displayName,
          reason: "directory-mismatch",
          rsaPublicKey: verified.rsaPublicKey,
          ecdsaPublicKey: verified.ecdsaPublicKey,
          rsaSpkiB64: verified.rsaPublicKeySpki,
          ecdsaSpkiB64: verified.ecdsaPublicKeySpki,
          expectedRsaSpkiB64: directoryKeys.rsaSpkiB64,
          expectedEcdsaSpkiB64: directoryKeys.ecdsaSpkiB64,
          expectedRsaPublicKey,
          expectedEcdsaPublicKey,
          ts: envelope.ts,
        });
        this.blockedPeers.add(envelope.from);

        const event: KeyChangedEvent = {
          userId: envelope.from,
          reason: "directory-mismatch",
          ts: Date.now(),
          expectedRsaSpkiB64: directoryKeys.rsaSpkiB64,
          receivedRsaSpkiB64: verified.rsaPublicKeySpki,
          expectedEcdsaSpkiB64: directoryKeys.ecdsaSpkiB64,
          receivedEcdsaSpkiB64: verified.ecdsaPublicKeySpki,
        };
        this.keyChangedEvents.push(event);
        return { action: "key-changed", roomId, event };
      }

      this.keybook.set(envelope.from, {
        displayName: verified.displayName,
        rsaPublicKey: verified.rsaPublicKey,
        ecdsaPublicKey: verified.ecdsaPublicKey,
        rsaSpkiB64: verified.rsaPublicKeySpki,
        ecdsaSpkiB64: verified.ecdsaPublicKeySpki,
      });
      this.callbacks.onPinnedPeersChange?.(this.exportPinnedPeers());
      return {
        action: "peer-pinned",
        roomId,
        userId: envelope.from,
        shouldReplyHello: true,
      };
    }

    if (
      existing.rsaSpkiB64 === verified.rsaPublicKeySpki &&
      existing.ecdsaSpkiB64 === verified.ecdsaPublicKeySpki
    ) {
      return {
        action: "peer-already-pinned",
        roomId,
        userId: envelope.from,
      };
    }

    this.pendingKeyChanges.set(envelope.from, {
      userId: envelope.from,
      displayName: verified.displayName,
      reason: "key-changed",
      rsaPublicKey: verified.rsaPublicKey,
      ecdsaPublicKey: verified.ecdsaPublicKey,
      rsaSpkiB64: verified.rsaPublicKeySpki,
      ecdsaSpkiB64: verified.ecdsaPublicKeySpki,
      expectedRsaSpkiB64: existing.rsaSpkiB64,
      expectedEcdsaSpkiB64: existing.ecdsaSpkiB64,
      expectedRsaPublicKey: existing.rsaPublicKey,
      expectedEcdsaPublicKey: existing.ecdsaPublicKey,
      ts: envelope.ts,
    });
    this.blockedPeers.add(envelope.from);

    const event: KeyChangedEvent = {
      userId: envelope.from,
      reason: "key-changed",
      ts: Date.now(),
      expectedRsaSpkiB64: existing.rsaSpkiB64,
      receivedRsaSpkiB64: verified.rsaPublicKeySpki,
      expectedEcdsaSpkiB64: existing.ecdsaSpkiB64,
      receivedEcdsaSpkiB64: verified.ecdsaPublicKeySpki,
    };
    this.keyChangedEvents.push(event);
    return { action: "key-changed", roomId, event };
  }

  private rememberSignature(sig: string): void {
    if (this.seenSigSet.has(sig) || this.maxReplaySignatures <= 0) {
      return;
    }

    while (this.seenSigQueue.length >= this.maxReplaySignatures) {
      const oldest = this.seenSigQueue.shift();
      if (oldest !== undefined) {
        this.seenSigSet.delete(oldest);
      }
    }

    this.seenSigQueue.push(sig);
    this.seenSigSet.add(sig);
    this.callbacks.onReplayCacheChange?.(this.exportReplayCache());
  }
}
