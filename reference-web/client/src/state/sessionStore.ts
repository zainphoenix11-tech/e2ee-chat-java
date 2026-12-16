import type { CodepadPayload } from "../features/collab/codepad.ts";
import type { WhiteboardPayload } from "../features/collab/whiteboard.ts";
import type { IdentityPublicKeys, SafetyFingerprint } from "../crypto/index.ts";
import type { WireEnvelope } from "../net/types.ts";
import type {
  PinnedPeersMap,
  StoredContact,
  StoredIdentity,
  VerifiedFingerprintsMap,
} from "../storage/index.ts";
import {
  MAX_REPLAY_SIGNATURES,
  PeerRegistry,
  type KeyChangedEvent,
  type KeySharePayload,
  type PeerKeys,
  type PeerRegistryCallbacks,
  type PendingKeyChange,
} from "./peerRegistry.ts";

export {
  MAX_REPLAY_SIGNATURES,
  PeerRegistry,
  type KeyChangedEvent,
  type KeyChangeReason,
  type KeySharePayload,
  type PeerKeys,
  type PendingKeyChange,
} from "./peerRegistry.ts";

export type IncomingEnvelopeResult =
  | {
      action: "peer-pinned";
      userId: string;
      shouldReplyHello: boolean;
    }
  | {
      action: "peer-already-pinned";
      userId: string;
    }
  | {
      action: "key-changed";
      event: KeyChangedEvent;
    }
  | {
      action: "text";
      from: string;
      text: string;
      ts: number;
      expiresAt?: number;
    }
  | {
      action: "key-share";
      from: string;
      ts: number;
      keyShare: KeySharePayload;
    }
  | {
      action: "file-chunk";
      from: string;
      ts: number;
      chunk: unknown;
    }
  | {
      action: "whiteboard";
      from: string;
      ts: number;
      payload: WhiteboardPayload;
    }
  | {
      action: "codepad";
      from: string;
      ts: number;
      payload: CodepadPayload;
    }
  | {
      action: "dropped";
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
    };

export type SessionStoreCallbacks = PeerRegistryCallbacks;

export interface SessionStoreFromIdentityParams {
  roomId: string;
  userId: string;
  identity: StoredIdentity;
  peerRegistry?: PeerRegistry;
  pinnedPeers?: PinnedPeersMap;
  verifiedFingerprints?: VerifiedFingerprintsMap;
  replayCache?: readonly string[];
  contacts?: readonly StoredContact[];
  maxReplaySignatures?: number;
  callbacks?: SessionStoreCallbacks;
}

/**
 * Room-scoped view over the account-wide `PeerRegistry`.
 * All peer pinning, verification, key-change blocks, and replay protection
 * live on `PeerRegistry` so trust state is shared seamlessly across DMs and
 * group rooms.
 */
export class SessionStore {
  readonly roomId: string;
  readonly registry: PeerRegistry;
  readonly userId: string;
  readonly rsaKeyPair: CryptoKeyPair;
  readonly ecdsaKeyPair: CryptoKeyPair;
  readonly rsaSpkiB64: string;
  readonly ecdsaSpkiB64: string;

  private constructor(roomId: string, registry: PeerRegistry) {
    this.roomId = roomId;
    this.registry = registry;
    this.userId = registry.userId;
    this.rsaKeyPair = registry.rsaKeyPair;
    this.ecdsaKeyPair = registry.ecdsaKeyPair;
    this.rsaSpkiB64 = registry.rsaSpkiB64;
    this.ecdsaSpkiB64 = registry.ecdsaSpkiB64;
  }

  static async fromIdentity(
    params: SessionStoreFromIdentityParams,
  ): Promise<SessionStore> {
    const registry =
      params.peerRegistry ??
      (await PeerRegistry.fromIdentity({
        userId: params.userId,
        identity: params.identity,
        pinnedPeers: params.pinnedPeers,
        verifiedFingerprints: params.verifiedFingerprints,
        replayCache: params.replayCache,
        contacts: params.contacts,
        maxReplaySignatures:
          params.maxReplaySignatures ?? MAX_REPLAY_SIGNATURES,
        callbacks: params.callbacks,
      }));
    return new SessionStore(params.roomId, registry);
  }

  getMyIdentityKeys(): IdentityPublicKeys {
    return this.registry.getMyIdentityKeys();
  }

  getKeybook(): ReadonlyMap<string, PeerKeys> {
    return this.registry.getKeybook();
  }

  exportPinnedPeers(): PinnedPeersMap {
    return this.registry.exportPinnedPeers();
  }

  exportVerifiedFingerprints(): VerifiedFingerprintsMap {
    return this.registry.exportVerifiedFingerprints();
  }

  exportReplayCache(): string[] {
    return this.registry.exportReplayCache();
  }

  getKeyChangedEvents(): readonly KeyChangedEvent[] {
    return this.registry.getKeyChangedEvents();
  }

  isPeerBlocked(userId: string): boolean {
    return this.registry.isPeerBlocked(userId);
  }

  getBlockedPeers(): ReadonlySet<string> {
    return this.registry.getBlockedPeers();
  }

  getPendingKeyChange(userId: string): PendingKeyChange | undefined {
    return this.registry.getPendingKeyChange(userId);
  }

  getPendingKeyChanges(): ReadonlyMap<string, PendingKeyChange> {
    return this.registry.getPendingKeyChanges();
  }

  async getPeerFingerprint(userId: string): Promise<SafetyFingerprint | null> {
    return this.registry.getPeerFingerprint(userId);
  }

  async getPendingKeyChangeFingerprint(
    userId: string,
  ): Promise<SafetyFingerprint | null> {
    return this.registry.getPendingKeyChangeFingerprint(userId);
  }

  async markVerified(userId: string): Promise<boolean> {
    return this.registry.markVerified(userId);
  }

  async isVerified(userId: string): Promise<boolean> {
    return this.registry.isVerified(userId);
  }

  acceptKeyChange(userId: string): boolean {
    return this.registry.acceptKeyChange(userId);
  }

  rejectKeyChange(userId: string): boolean {
    return this.registry.rejectKeyChange(userId);
  }

  async createHelloEnvelope(ts?: number): Promise<WireEnvelope> {
    return this.registry.createHelloEnvelope(this.roomId, ts);
  }

  async encryptTextMessage(
    text: string,
    ts?: number,
    recipientUserIds?: ReadonlySet<string>,
    expiresAt?: number,
  ): Promise<{
    envelope: WireEnvelope;
    recipientCount: number;
    excludedBlockedPeers: string[];
  }> {
    return this.registry.encryptTextMessage(
      this.roomId,
      text,
      ts,
      recipientUserIds,
      expiresAt,
    );
  }

  async handleIncomingEnvelope(
    envelope: WireEnvelope,
  ): Promise<IncomingEnvelopeResult> {
    const res = await this.registry.handleIncomingEnvelope(
      envelope,
      this.roomId,
    );
    switch (res.action) {
      case "peer-pinned":
        return {
          action: "peer-pinned",
          userId: res.userId,
          shouldReplyHello: res.shouldReplyHello,
        };
      case "peer-already-pinned":
        return { action: "peer-already-pinned", userId: res.userId };
      case "key-changed":
        return { action: "key-changed", event: res.event };
      case "text":
        return {
          action: "text",
          from: res.from,
          text: res.text,
          ts: res.ts,
          ...(res.expiresAt !== undefined ? { expiresAt: res.expiresAt } : {}),
        };
      case "key-share":
        return {
          action: "key-share",
          from: res.from,
          ts: res.ts,
          keyShare: res.keyShare,
        };
      case "file-chunk":
        return {
          action: "file-chunk",
          from: res.from,
          ts: res.ts,
          chunk: res.chunk,
        };
      case "whiteboard":
        return {
          action: "whiteboard",
          from: res.from,
          ts: res.ts,
          payload: res.payload,
        };
      case "codepad":
        return {
          action: "codepad",
          from: res.from,
          ts: res.ts,
          payload: res.payload,
        };
      case "dropped":
        return { action: "dropped", reason: res.reason };
      case "ignored":
        return { action: "ignored" };
    }
  }
}
