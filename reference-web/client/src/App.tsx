import { useEffect, useRef, useState, type ChangeEvent, type FormEvent, type KeyboardEvent } from "react";
import { toBufferBytes, type SafetyFingerprint } from "./crypto/index.ts";
import {
  AccountSession,
  cancelPendingKeyDecision,
  confirmNewDeviceKeys,
  getDmPeerFromRoomId,
  getDmRoomId,
  isValidAccountUsername,
  loginAndInspectAccount,
  MAX_CONTACTS,
  MAX_MESSAGE_LENGTH,
  registerAndUnlockAccount,
  replaceServerKeysWithLocal,
  validateGroupRoomId,
  type PendingKeyDecision,
} from "./features/auth/accountSession.ts";
import { getDefaultWsUrl } from "./features/auth/apiClient.ts";
import { AuthScreen, type AuthMode } from "./features/auth/AuthScreen.tsx";
import { KeyDecisionScreen } from "./features/auth/KeyDecisionScreen.tsx";
import { MessageContent } from "./features/chat/MessageContent.tsx";
import {
  CODEPAD_DEBOUNCE_MS,
  applyLocalCodepadEdit,
  createInitialCodepadState,
  resolveCodepad,
  type CodepadLanguage,
  type CodepadPayload,
} from "./features/collab/codepad.ts";
import {
  applyWhiteboardPayload,
  createPeerRateLimiter,
  type NormalizedPoint,
  type WhiteboardPayload,
  type WhiteboardStroke,
  type WhiteboardStrokePayload,
} from "./features/collab/whiteboard.ts";
import { CodepadPanel } from "./features/codepad/CodepadPanel.tsx";
import { WhiteboardPanel } from "./features/whiteboard/WhiteboardPanel.tsx";
import { SettingsModal } from "./features/settings/SettingsModal.tsx";
import {
  GroupVaultModal,
  type OnlineVaultContact,
  type ShareAssignment,
} from "./features/vault/GroupVaultModal.tsx";
import {
  EPHEMERAL_TIMER_OPTIONS,
  createEphemeralMessage,
  formatRemainingCountdown,
  getMessageDisplayText,
  hasAnyExpiringMessages,
  pruneExpiredMessagesByRoom,
  startEphemeralSweepTimer,
  wipeAllEphemeralMessages,
  type EphemeralChatMessage,
  type EphemeralDurationMs,
} from "./features/ephemeral/ephemeralMessages.ts";
import {
  KeyChangeBanner,
  type BlockedPeerAlert,
} from "./features/security/KeyChangeBanner.tsx";
import { VerifyPeerModal } from "./features/security/VerifyPeerModal.tsx";
import {
  FileMessageCard,
  type SessionFileAttachment,
} from "./features/files/FileMessageCard.tsx";
import {
  FILE_ACCEPT_ATTRIBUTE,
  FILE_CHUNK_PAUSE_MS,
  FileTransferAssembler,
  isAllowedImageType,
  prepareFileChunks,
} from "./features/files/fileSharing.ts";
import {
  WsClient,
  type ConnectionStatus,
  type WireTrafficEntry,
} from "./net/wsClient.ts";
import type { KeyChangeReason, PeerRegistry } from "./state/peerRegistry.ts";
import type { DecoySessionData } from "./state/decoyData.ts";
import type { StoredContact, StoredReceivedShare } from "./storage/index.ts";
import "./App.css";

interface LoggedWireFrame extends WireTrafficEntry {
  id: string;
}

interface VerifyTargetState {
  userId: string;
  peerName: string;
  fingerprint: SafetyFingerprint | null;
  pendingFingerprint: SafetyFingerprint | null;
  isBlocked: boolean;
  keyChangeReason?: KeyChangeReason;
}

interface FileTransferProgress {
  id: string;
  direction: "sending" | "receiving";
  fileName: string;
  completedChunks: number;
  totalChunks: number;
}

type ConversationTab = "chat" | "whiteboard" | "codepad";

interface RoomWhiteboardState {
  strokes: WhiteboardStroke[];
  clearedBy: string | null;
}

interface RoomCodepadState {
  state: CodepadPayload;
  lastSeenRemoteRev: number;
  lastEditedBy: string | null;
}

const MAX_WIRE_FRAMES = 20;
const NEAR_LIMIT_THRESHOLD = 3500;

function formatTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });
}

function truncateText(value: string, maxLength: number): string {
  if (value.length <= maxLength) {
    return value;
  }
  return `${value.slice(0, maxLength)}...`;
}

function App() {
  const [authMode, setAuthMode] = useState<AuthMode>("login");
  const [isAuthBusy, setIsAuthBusy] = useState(false);
  const [authBusyMessage, setAuthBusyMessage] = useState<string | null>(null);
  const [accountSession, setAccountSession] = useState<AccountSession | null>(
    null,
  );
  const [decoyUsername, setDecoyUsername] = useState<string | null>(null);
  const [pendingDecision, setPendingDecision] =
    useState<PendingKeyDecision | null>(null);

  const [contacts, setContacts] = useState<StoredContact[]>([]);
  const [contactInput, setContactInput] = useState("");
  const [contactError, setContactError] = useState<string | null>(null);
  const [isAddingContact, setIsAddingContact] = useState(false);
  const [removeConfirmUser, setRemoveConfirmUser] = useState<string | null>(
    null,
  );

  const [joinedGroupRooms, setJoinedGroupRooms] = useState<string[]>([]);
  const [groupRoomInput, setGroupRoomInput] = useState("");
  const [groupRoomError, setGroupRoomError] = useState<string | null>(null);

  const [selectedRoomId, setSelectedRoomId] = useState<string | null>(null);
  const [presenceByRoom, setPresenceByRoom] = useState<
    Record<string, string[]>
  >({});
  const [unreadByRoom, setUnreadByRoom] = useState<Record<string, number>>({});
  const [messagesByRoom, setMessagesByRoom] = useState<
    Record<string, EphemeralChatMessage[]>
  >({});
  const [ephemeralTtlMs, setEphemeralTtlMs] = useState<EphemeralDurationMs>(0);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const [status, setStatus] = useState<ConnectionStatus>("disconnected");
  const [statusDetail, setStatusDetail] = useState<string | undefined>(
    undefined,
  );
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [pinnedPeers, setPinnedPeers] = useState<string[]>([]);
  const [verifiedPeers, setVerifiedPeers] = useState<Record<string, boolean>>(
    {},
  );
  const [blockedPeers, setBlockedPeers] = useState<string[]>([]);
  const [blockedPeerAlerts, setBlockedPeerAlerts] = useState<
    BlockedPeerAlert[]
  >([]);
  const [keyChangedRoomsByPeer, setKeyChangedRoomsByPeer] = useState<
    Record<string, string[]>
  >({});
  const [verifyTarget, setVerifyTarget] = useState<VerifyTargetState | null>(
    null,
  );
  const [draft, setDraft] = useState("");
  const [showServerView, setShowServerView] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [showGroupVault, setShowGroupVault] = useState(false);
  const [receivedShares, setReceivedShares] = useState<StoredReceivedShare[]>(
    [],
  );
  const [wireFrames, setWireFrames] = useState<LoggedWireFrame[]>([]);
  const [sessionFilesByMsgId, setSessionFilesByMsgId] = useState<
    Record<string, SessionFileAttachment>
  >({});
  const [fileProgressByRoom, setFileProgressByRoom] = useState<
    Record<string, FileTransferProgress[]>
  >({});
  const [fileErrorByRoom, setFileErrorByRoom] = useState<
    Record<string, string>
  >({});
  const [isSendingFile, setIsSendingFile] = useState(false);

  const [activeTabByRoom, setActiveTabByRoom] = useState<
    Record<string, ConversationTab>
  >({});
  const [whiteboardByRoom, setWhiteboardByRoom] = useState<
    Record<string, RoomWhiteboardState>
  >({});
  const [codepadByRoom, setCodepadByRoom] = useState<
    Record<string, RoomCodepadState>
  >({});
  const [unreadWhiteboardByRoom, setUnreadWhiteboardByRoom] = useState<
    Record<string, boolean>
  >({});
  const [unreadCodepadByRoom, setUnreadCodepadByRoom] = useState<
    Record<string, boolean>
  >({});

  const clientRef = useRef<WsClient | null>(null);
  const statusRef = useRef<ConnectionStatus>("disconnected");
  const accountSessionRef = useRef<AccountSession | null>(null);
  const decoyUsernameRef = useRef<string | null>(null);
  const peerRegistryRef = useRef<PeerRegistry | null>(null);
  const selectedRoomIdRef = useRef<string | null>(null);
  const presenceByRoomRef = useRef<Record<string, string[]>>({});
  const messagesByRoomRef = useRef<Record<string, EphemeralChatMessage[]>>({});
  const activeTabByRoomRef = useRef<Record<string, ConversationTab>>({});
  const codepadByRoomRef = useRef<Record<string, RoomCodepadState>>({});
  const codepadDebounceTimersRef = useRef<
    Map<string, ReturnType<typeof setTimeout>>
  >(new Map());
  const whiteboardRateLimiterRef = useRef(createPeerRateLimiter());
  const lastGroupJoinAttemptRef = useRef<string | null>(null);
  const verifyTargetIdRef = useRef<string | null>(null);
  const envelopeQueueRef = useRef<Promise<void>>(Promise.resolve());
  const seqRef = useRef(0);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);
  const composerRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const fileAssemblerRef = useRef<FileTransferAssembler | null>(null);
  const sessionFilesRef = useRef<Record<string, SessionFileAttachment>>({});

  useEffect(() => {
    statusRef.current = status;
  }, [status]);

  useEffect(() => {
    accountSessionRef.current = accountSession;
  }, [accountSession]);

  useEffect(() => {
    activeTabByRoomRef.current = activeTabByRoom;
  }, [activeTabByRoom]);

  useEffect(() => {
    decoyUsernameRef.current = decoyUsername;
  }, [decoyUsername]);

  useEffect(() => {
    selectedRoomIdRef.current = selectedRoomId;
  }, [selectedRoomId]);

  useEffect(() => {
    presenceByRoomRef.current = presenceByRoom;
  }, [presenceByRoom]);

  useEffect(() => {
    messagesByRoomRef.current = messagesByRoom;
  }, [messagesByRoom]);

  useEffect(() => {
    sessionFilesRef.current = sessionFilesByMsgId;
  }, [sessionFilesByMsgId]);

  useEffect(() => {
    verifyTargetIdRef.current = verifyTarget?.userId ?? null;
  }, [verifyTarget]);

  const hasExpiringMessages = hasAnyExpiringMessages(messagesByRoom);

  useEffect(() => {
    if (!hasExpiringMessages) {
      return;
    }
    return startEphemeralSweepTimer((tickNow) => {
      setNowMs(tickNow);
      setMessagesByRoom((prev) => {
        const { next, changed } = pruneExpiredMessagesByRoom(prev, tickNow);
        return changed ? next : prev;
      });
    });
  }, [hasExpiringMessages]);

  function clearSessionFiles(): void {
    for (const file of Object.values(sessionFilesRef.current)) {
      if (file.previewUrl) {
        URL.revokeObjectURL(file.previewUrl);
      }
      file.bytes.fill(0);
    }
    sessionFilesRef.current = {};
    setSessionFilesByMsgId({});
  }

  function upsertFileProgress(roomId: string, item: FileTransferProgress): void {
    setFileProgressByRoom((prev) => {
      const list = prev[roomId] ?? [];
      const idx = list.findIndex((entry) => entry.id === item.id);
      const nextList =
        idx >= 0
          ? list.map((entry, i) => (i === idx ? item : entry))
          : [...list, item];
      return { ...prev, [roomId]: nextList };
    });
  }

  function removeFileProgress(roomId: string, id: string): void {
    setFileProgressByRoom((prev) => {
      const list = prev[roomId];
      if (!list) {
        return prev;
      }
      const nextList = list.filter((entry) => entry.id !== id);
      if (nextList.length === 0) {
        const next = { ...prev };
        delete next[roomId];
        return next;
      }
      return { ...prev, [roomId]: nextList };
    });
  }

  function clearCodepadTimers(): void {
    for (const timer of codepadDebounceTimersRef.current.values()) {
      globalThis.clearTimeout(timer);
    }
    codepadDebounceTimersRef.current.clear();
  }

  function cleanupRoomCollabState(roomId: string): void {
    const timer = codepadDebounceTimersRef.current.get(roomId);
    if (timer !== undefined) {
      globalThis.clearTimeout(timer);
      codepadDebounceTimersRef.current.delete(roomId);
    }
    setActiveTabByRoom((prev) => {
      if (!(roomId in prev)) return prev;
      const next = { ...prev };
      delete next[roomId];
      activeTabByRoomRef.current = next;
      return next;
    });
    setWhiteboardByRoom((prev) => {
      if (!(roomId in prev)) return prev;
      const next = { ...prev };
      delete next[roomId];
      return next;
    });
    if (roomId in codepadByRoomRef.current) {
      const next = { ...codepadByRoomRef.current };
      delete next[roomId];
      codepadByRoomRef.current = next;
      setCodepadByRoom(next);
    }
    setUnreadWhiteboardByRoom((prev) => {
      if (!(roomId in prev)) return prev;
      const next = { ...prev };
      delete next[roomId];
      return next;
    });
    setUnreadCodepadByRoom((prev) => {
      if (!(roomId in prev)) return prev;
      const next = { ...prev };
      delete next[roomId];
      return next;
    });
  }

  function resetChatViewState(): void {
    peerRegistryRef.current = null;
    selectedRoomIdRef.current = null;
    presenceByRoomRef.current = {};
    lastGroupJoinAttemptRef.current = null;
    fileAssemblerRef.current?.clear();
    clearSessionFiles();
    clearCodepadTimers();
    whiteboardRateLimiterRef.current.reset();
    activeTabByRoomRef.current = {};
    codepadByRoomRef.current = {};
    wipeAllEphemeralMessages(messagesByRoomRef.current);
    messagesByRoomRef.current = {};
    setContacts([]);
    setContactInput("");
    setContactError(null);
    setRemoveConfirmUser(null);
    setJoinedGroupRooms([]);
    setGroupRoomInput("");
    setGroupRoomError(null);
    setSelectedRoomId(null);
    setPresenceByRoom({});
    setUnreadByRoom({});
    setMessagesByRoom({});
    setFileProgressByRoom({});
    setFileErrorByRoom({});
    setIsSendingFile(false);
    setActiveTabByRoom({});
    setWhiteboardByRoom({});
    setCodepadByRoom({});
    setUnreadWhiteboardByRoom({});
    setUnreadCodepadByRoom({});
    setEphemeralTtlMs(0);
    setPinnedPeers([]);
    setVerifiedPeers({});
    setBlockedPeers([]);
    setBlockedPeerAlerts([]);
    setKeyChangedRoomsByPeer({});
    setVerifyTarget(null);
    setShowSettings(false);
    setShowGroupVault(false);
    setReceivedShares([]);
    setWireFrames([]);
    setDraft("");
  }

  async function syncSecurityState(registry: PeerRegistry): Promise<void> {
    const keybook = registry.getKeybook();
    const pinnedIds = Array.from(keybook.keys());

    const verifiedEntries = await Promise.all(
      pinnedIds.map(async (peerId) => {
        const verified = await registry.isVerified(peerId);
        return [peerId, verified] as const;
      }),
    );

    const blockedIds = Array.from(registry.getBlockedPeers());
    const alertCandidates = await Promise.all(
      blockedIds.map(async (peerId): Promise<BlockedPeerAlert | null> => {
        const pending = registry.getPendingKeyChange(peerId);
        const [oldFingerprint, newFingerprint] = await Promise.all([
          registry.getPeerFingerprint(peerId),
          registry.getPendingKeyChangeFingerprint(peerId),
        ]);
        if (!oldFingerprint || !newFingerprint) {
          return null;
        }
        return {
          userId: peerId,
          displayName:
            keybook.get(peerId)?.displayName ?? pending?.displayName ?? peerId,
          reason: pending?.reason ?? "key-changed",
          oldFingerprint,
          newFingerprint,
        };
      }),
    );

    const openVerifyId = verifyTargetIdRef.current;
    const [openVerifyFp, openPendingFp] = openVerifyId
      ? await Promise.all([
          registry.getPeerFingerprint(openVerifyId),
          registry.getPendingKeyChangeFingerprint(openVerifyId),
        ])
      : [null, null];

    if (peerRegistryRef.current !== registry) {
      return;
    }

    setPinnedPeers(pinnedIds);
    setVerifiedPeers(Object.fromEntries(verifiedEntries));
    setBlockedPeers(blockedIds);
    setBlockedPeerAlerts(
      alertCandidates.filter(
        (item): item is BlockedPeerAlert => item !== null,
      ),
    );

    if (openVerifyId) {
      if (openVerifyFp || openPendingFp) {
        const pending = registry.getPendingKeyChange(openVerifyId);
        setVerifyTarget({
          userId: openVerifyId,
          peerName:
            keybook.get(openVerifyId)?.displayName ??
            pending?.displayName ??
            openVerifyId,
          fingerprint: openVerifyFp,
          pendingFingerprint: openPendingFp,
          isBlocked: registry.isPeerBlocked(openVerifyId),
          keyChangeReason: pending?.reason,
        });
      } else {
        setVerifyTarget(null);
      }
    }
  }

  useEffect(() => {
    const client = new WsClient();
    clientRef.current = client;
    const fileAssembler = new FileTransferAssembler({
      onTransferExpired: (notice) => {
        removeFileProgress(notice.roomId, notice.key);
        setFileErrorByRoom((prev) => ({
          ...prev,
          [notice.roomId]: `Incomplete file transfer "${notice.fileName}" timed out after 60s and was discarded.`,
        }));
      },
    });
    fileAssemblerRef.current = fileAssembler;

    const unsubStatus = client.onStatus((nextStatus, detail) => {
      setStatus(nextStatus);
      setStatusDetail(detail);

      if (nextStatus === "connected") {
        setErrorBanner(null);
        return;
      }

      if (nextStatus === "error" && detail === "room-full") {
        const failedRoom = lastGroupJoinAttemptRef.current;
        lastGroupJoinAttemptRef.current = null;
        if (failedRoom) {
          setJoinedGroupRooms((prev) => prev.filter((id) => id !== failedRoom));
          setSelectedRoomId((prev) => (prev === failedRoom ? null : prev));
        }
        setErrorBanner(
          "This room already has the maximum of 6 members. Please choose a different room.",
        );
        const account = accountSessionRef.current;
        const registry = peerRegistryRef.current;
        const token = account?.getToken();
        if (account && registry && token) {
          client.connect(getDefaultWsUrl(), token);
          for (const c of account.getContacts()) {
            const dmRoomId = getDmRoomId(account.username, c.username);
            client.join(dmRoomId, account.username, () =>
              registry.createHelloEnvelope(dmRoomId),
            );
          }
        }
        return;
      }

      if (nextStatus === "error" && detail === "replaced") {
        accountSessionRef.current?.clearMemory();
        accountSessionRef.current = null;
        setAccountSession(null);
        setPendingDecision(null);
        resetChatViewState();
        setErrorBanner("You signed in somewhere else");
        return;
      }

      if (nextStatus === "error" && detail === "auth-failed") {
        accountSessionRef.current?.clearMemory();
        accountSessionRef.current = null;
        setAccountSession(null);
        setPendingDecision(null);
        resetChatViewState();
        setErrorBanner(
          "Session expired or authentication failed. Please log in again.",
        );
      }
    });

    const unsubPresence = client.onPresence((update) => {
      const prevUsers = presenceByRoomRef.current[update.roomId] ?? [];
      const nextMap = {
        ...presenceByRoomRef.current,
        [update.roomId]: update.users,
      };
      presenceByRoomRef.current = nextMap;
      setPresenceByRoom(nextMap);

      const account = accountSessionRef.current;
      const registry = peerRegistryRef.current;
      if (account && registry && prevUsers.includes(account.username)) {
        const keybook = registry.getKeybook();
        const newlyJoinedPinnedPeer = update.users.some(
          (user) =>
            user !== account.username &&
            !prevUsers.includes(user) &&
            keybook.has(user),
        );
        if (newlyJoinedPinnedPeer) {
          void registry.createHelloEnvelope(update.roomId).then((hello) => {
            if (peerRegistryRef.current === registry) {
              client.send(hello);
            }
          });
        }
      }
    });

    const unsubWire = client.onWireTraffic((entry) => {
      seqRef.current += 1;
      const logged: LoggedWireFrame = {
        ...entry,
        id: `${entry.ts}-${seqRef.current}`,
      };
      setWireFrames((prev) => [...prev.slice(-(MAX_WIRE_FRAMES - 1)), logged]);
    });

    const unsubEnvelope = client.onEnvelope((envelope) => {
      // Serialize async Web Crypto verification/decryption so back-to-back
      // frames (e.g. a peer's "hello" followed immediately by "text") are
      // processed in strict arrival order.
      envelopeQueueRef.current = envelopeQueueRef.current.then(async () => {
        const registry = peerRegistryRef.current;
        const account = accountSessionRef.current;
        if (!registry || !account) {
          return;
        }

        const result = await registry.handleIncomingEnvelope(envelope);
        if (peerRegistryRef.current !== registry) {
          return;
        }

        if (result.action === "peer-pinned") {
          await syncSecurityState(registry);
          if (peerRegistryRef.current !== registry) {
            return;
          }
          if (result.shouldReplyHello) {
            const replyHello = await registry.createHelloEnvelope(
              result.roomId,
            );
            if (peerRegistryRef.current === registry) {
              client.send(replyHello);
            }
          }
          return;
        }

        if (result.action === "key-changed") {
          setKeyChangedRoomsByPeer((prev) => {
            const existing = prev[result.event.userId] ?? [];
            if (existing.includes(result.roomId)) {
              return prev;
            }
            return {
              ...prev,
              [result.event.userId]: [...existing, result.roomId],
            };
          });
          await syncSecurityState(registry);
          return;
        }

        if (result.action === "text") {
          seqRef.current += 1;
          const incoming = createEphemeralMessage({
            id: `${result.ts}-${seqRef.current}`,
            from: result.from,
            text: result.text,
            ts: result.ts,
            isOwn: false,
            ...(result.expiresAt !== undefined
              ? { expiresAt: result.expiresAt }
              : {}),
          });

          if (incoming.expiresAt !== undefined) {
            setNowMs(Date.now());
          }

          setMessagesByRoom((prev) => {
            const existing =
              prev[result.roomId] ?? account.getRoomHistory(result.roomId);
            return {
              ...prev,
              [result.roomId]: [...existing, incoming],
            };
          });

          if (result.roomId !== selectedRoomIdRef.current) {
            setUnreadByRoom((prev) => ({
              ...prev,
              [result.roomId]: (prev[result.roomId] ?? 0) + 1,
            }));
          }

          // AccountSession.appendMessage enforces the storage guard so messages
          // with `expiresAt` are never written to IndexedDB.
          await account.appendMessage(result.roomId, incoming);
          return;
        }

        if (result.action === "key-share") {
          const shareString = `${result.keyShare.shareIndex}:${result.keyShare.shareHex}`;
          const storedShare: StoredReceivedShare = {
            id: `${result.keyShare.vaultId}:${result.keyShare.shareIndex}:${result.from}:${result.ts}`,
            vaultId: result.keyShare.vaultId,
            share: shareString,
            shareIndex: result.keyShare.shareIndex,
            threshold: result.keyShare.threshold,
            total: result.keyShare.total,
            from: result.from,
            receivedAt: result.ts,
          };
          await account.addReceivedShare(storedShare);
          if (accountSessionRef.current === account) {
            setReceivedShares(account.getReceivedShares());
          }
          return;
        }

        if (result.action === "file-chunk") {
          if (!result.roomId.startsWith("dm:")) {
            return;
          }
          const ingest = await fileAssembler.ingestChunk(
            { roomId: result.roomId, from: result.from },
            result.chunk,
          );
          if (peerRegistryRef.current !== registry) {
            return;
          }

          if (ingest.status === "progress" || ingest.status === "duplicate") {
            upsertFileProgress(result.roomId, {
              id: ingest.key,
              direction: "receiving",
              fileName: ingest.fileName,
              completedChunks: ingest.receivedChunks,
              totalChunks: ingest.totalChunks,
            });
            return;
          }

          if (ingest.status === "discarded") {
            removeFileProgress(result.roomId, ingest.key);
            if (ingest.reason !== "Transfer was already discarded.") {
              setFileErrorByRoom((prev) => ({
                ...prev,
                [result.roomId]: ingest.reason,
              }));
            }
            return;
          }

          if (ingest.status === "hash-mismatch") {
            removeFileProgress(result.roomId, ingest.key);
            setFileErrorByRoom((prev) => ({
              ...prev,
              [result.roomId]: ingest.message,
            }));
            return;
          }

          if (ingest.status === "complete") {
            removeFileProgress(result.roomId, ingest.key);
            const previewUrl =
              ingest.isImage &&
              isAllowedImageType(ingest.fileName, ingest.mimeType)
                ? URL.createObjectURL(
                    new Blob([toBufferBytes(ingest.bytes)], {
                      type: ingest.mimeType,
                    }),
                  )
                : undefined;

            seqRef.current += 1;
            const msgId = `${result.ts}-${seqRef.current}`;
            const sessionOnlyNote = `File: ${ingest.fileName} (session only)`;
            const incoming = createEphemeralMessage({
              id: msgId,
              from: result.from,
              text: sessionOnlyNote,
              ts: result.ts,
              isOwn: false,
            });

            setSessionFilesByMsgId((prev) => ({
              ...prev,
              [msgId]: {
                fileName: ingest.fileName,
                mimeType: ingest.mimeType,
                sizeBytes: ingest.sizeBytes,
                sha256: ingest.sha256,
                bytes: ingest.bytes,
                ...(previewUrl ? { previewUrl } : {}),
              },
            }));

            setMessagesByRoom((prev) => {
              const existing =
                prev[result.roomId] ?? account.getRoomHistory(result.roomId);
              return {
                ...prev,
                [result.roomId]: [...existing, incoming],
              };
            });

            if (result.roomId !== selectedRoomIdRef.current) {
              setUnreadByRoom((prev) => ({
                ...prev,
                [result.roomId]: (prev[result.roomId] ?? 0) + 1,
              }));
            }

            // Persist ONLY the session-only placeholder text to encrypted history;
            // file bytes stay strictly in session memory.
            await account.appendMessage(result.roomId, {
              id: msgId,
              from: result.from,
              text: sessionOnlyNote,
              ts: result.ts,
              isOwn: false,
            });
          }
          return;
        }

        if (result.action === "whiteboard") {
          if (!whiteboardRateLimiterRef.current.allow(result.from)) {
            return;
          }
          setWhiteboardByRoom((prev) => {
            const current = prev[result.roomId] ?? {
              strokes: [],
              clearedBy: null,
            };
            const nextStrokes = applyWhiteboardPayload(
              current.strokes,
              result.payload,
            );
            const nextClearedBy =
              result.payload.op === "clear" ? result.from : null;
            return {
              ...prev,
              [result.roomId]: {
                strokes: nextStrokes,
                clearedBy: nextClearedBy,
              },
            };
          });
          const activeTab = activeTabByRoomRef.current[result.roomId] ?? "chat";
          if (
            result.roomId !== selectedRoomIdRef.current ||
            activeTab !== "whiteboard"
          ) {
            setUnreadWhiteboardByRoom((prev) =>
              prev[result.roomId] ? prev : { ...prev, [result.roomId]: true },
            );
          }
          return;
        }

        if (result.action === "codepad") {
          const current = codepadByRoomRef.current[result.roomId] ?? {
            state: createInitialCodepadState(),
            lastSeenRemoteRev: 0,
            lastEditedBy: null,
          };
          const nextLastSeenRemoteRev = Math.max(
            current.lastSeenRemoteRev,
            result.payload.rev,
          );
          const resolved = resolveCodepad(
            current.state,
            result.payload,
            result.from,
            account.username,
          );
          const nextEntry: RoomCodepadState = {
            state: resolved.state,
            lastSeenRemoteRev: nextLastSeenRemoteRev,
            lastEditedBy: resolved.accepted
              ? result.from
              : current.lastEditedBy,
          };
          codepadByRoomRef.current = {
            ...codepadByRoomRef.current,
            [result.roomId]: nextEntry,
          };
          setCodepadByRoom(codepadByRoomRef.current);

          if (resolved.accepted) {
            const activeTab =
              activeTabByRoomRef.current[result.roomId] ?? "chat";
            if (
              result.roomId !== selectedRoomIdRef.current ||
              activeTab !== "codepad"
            ) {
              setUnreadCodepadByRoom((prev) =>
                prev[result.roomId] ? prev : { ...prev, [result.roomId]: true },
              );
            }
          }
        }
      });
    });

    return () => {
      unsubStatus();
      unsubPresence();
      unsubWire();
      unsubEnvelope();
      fileAssembler.clear();
      fileAssemblerRef.current = null;
      clearSessionFiles();
      clearCodepadTimers();
      client.disconnect();
      clientRef.current = null;
      peerRegistryRef.current = null;
      wipeAllEphemeralMessages(messagesByRoomRef.current);
      accountSessionRef.current?.clearMemory();
      accountSessionRef.current = null;
    };
  }, []);

  const activeMessages = selectedRoomId
    ? (messagesByRoom[selectedRoomId] ??
      accountSession?.getRoomHistory(selectedRoomId) ??
      [])
    : [];

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [activeMessages.length, selectedRoomId]);

  async function activateSession(nextSession: AccountSession): Promise<void> {
    nextSession.setStorageErrorHandler((msg) => setErrorBanner(msg));
    decoyUsernameRef.current = null;
    setDecoyUsername(null);
    accountSessionRef.current = nextSession;
    setAccountSession(nextSession);
    setPendingDecision(null);
    setErrorBanner(null);
    resetChatViewState();

    const initialContacts = nextSession.getContacts();
    setContacts(initialContacts);
    setReceivedShares(nextSession.getReceivedShares());

    const registry = await nextSession.getPeerRegistry();
    if (accountSessionRef.current !== nextSession) {
      return;
    }

    peerRegistryRef.current = registry;
    await syncSecurityState(registry);
    if (accountSessionRef.current !== nextSession) {
      return;
    }

    const client = clientRef.current;
    const token = nextSession.getToken();
    if (client && token) {
      client.connect(getDefaultWsUrl(), token);
      for (const contact of initialContacts) {
        const dmRoomId = getDmRoomId(nextSession.username, contact.username);
        client.join(dmRoomId, nextSession.username, () =>
          registry.createHelloEnvelope(dmRoomId),
        );
      }
    }
  }

  function activateDecoySession(decoy: DecoySessionData): void {
    clientRef.current?.disconnect();
    accountSessionRef.current?.clearMemory();
    accountSessionRef.current = null;
    setAccountSession(null);
    setPendingDecision(null);
    setErrorBanner(null);
    resetChatViewState();

    decoyUsernameRef.current = decoy.username;
    setDecoyUsername(decoy.username);
    setStatus("disconnected");
    setStatusDetail(undefined);
    setContacts(decoy.contacts);
    setVerifiedPeers(decoy.verifiedPeers);
    setMessagesByRoom(decoy.roomHistories);
    messagesByRoomRef.current = decoy.roomHistories;
    selectedRoomIdRef.current = decoy.initialRoomId;
    setSelectedRoomId(decoy.initialRoomId);
  }

  async function handleLogin(username: string, password: string): Promise<void> {
    setIsAuthBusy(true);
    setAuthBusyMessage("Deriving keys & unlocking vault...");
    setErrorBanner(null);

    try {
      const result = await loginAndInspectAccount(username, password);
      if (result.status === "authenticated") {
        await activateSession(result.session);
      } else if (result.status === "decoy") {
        activateDecoySession(result.decoy);
      } else {
        setPendingDecision(result.decision);
      }
    } catch (err) {
      setErrorBanner(
        err instanceof Error ? err.message : "invalid username or password",
      );
    } finally {
      setIsAuthBusy(false);
      setAuthBusyMessage(null);
    }
  }

  async function handleRegister(
    username: string,
    password: string,
    passwordConfirm: string,
  ): Promise<void> {
    setIsAuthBusy(true);
    setAuthBusyMessage("Creating your keys...");
    setErrorBanner(null);

    try {
      const nextSession = await registerAndUnlockAccount(
        username,
        password,
        passwordConfirm,
      );
      await activateSession(nextSession);
    } catch (err) {
      setErrorBanner(
        err instanceof Error ? err.message : "Registration failed.",
      );
    } finally {
      setIsAuthBusy(false);
      setAuthBusyMessage(null);
    }
  }

  async function handleConfirmDecision(): Promise<void> {
    if (!pendingDecision) {
      return;
    }
    setIsAuthBusy(true);
    setAuthBusyMessage(
      pendingDecision.kind === "new-device"
        ? "Creating your keys..."
        : "Updating server keys...",
    );
    setErrorBanner(null);

    try {
      const nextSession =
        pendingDecision.kind === "new-device"
          ? await confirmNewDeviceKeys(pendingDecision)
          : await replaceServerKeysWithLocal(pendingDecision);
      await activateSession(nextSession);
    } catch (err) {
      setErrorBanner(
        err instanceof Error ? err.message : "Failed to update account keys.",
      );
    } finally {
      setIsAuthBusy(false);
      setAuthBusyMessage(null);
    }
  }

  async function handleCancelDecision(): Promise<void> {
    const decision = pendingDecision;
    setPendingDecision(null);
    setErrorBanner(null);
    if (decision) {
      await cancelPendingKeyDecision(decision);
    }
  }

  function handleSelectConversation(roomId: string): void {
    const account = accountSessionRef.current;
    selectedRoomIdRef.current = roomId;
    setSelectedRoomId(roomId);
    setDraft("");
    setUnreadByRoom((prev) => {
      if (!prev[roomId]) {
        return prev;
      }
      const next = { ...prev };
      delete next[roomId];
      return next;
    });
    const currentTab = activeTabByRoomRef.current[roomId] ?? "chat";
    if (currentTab === "whiteboard") {
      setUnreadWhiteboardByRoom((prev) => {
        if (!prev[roomId]) return prev;
        const next = { ...prev };
        delete next[roomId];
        return next;
      });
    } else if (currentTab === "codepad") {
      setUnreadCodepadByRoom((prev) => {
        if (!prev[roomId]) return prev;
        const next = { ...prev };
        delete next[roomId];
        return next;
      });
    }
    if (account) {
      setMessagesByRoom((prev) => {
        if (prev[roomId]) {
          return prev;
        }
        return {
          ...prev,
          [roomId]: account.getRoomHistory(roomId),
        };
      });
    }
  }

  function handleSelectTab(roomId: string, tab: ConversationTab): void {
    activeTabByRoomRef.current = {
      ...activeTabByRoomRef.current,
      [roomId]: tab,
    };
    setActiveTabByRoom(activeTabByRoomRef.current);
    if (tab === "whiteboard") {
      setUnreadWhiteboardByRoom((prev) => {
        if (!prev[roomId]) return prev;
        const next = { ...prev };
        delete next[roomId];
        return next;
      });
    } else if (tab === "codepad") {
      setUnreadCodepadByRoom((prev) => {
        if (!prev[roomId]) return prev;
        const next = { ...prev };
        delete next[roomId];
        return next;
      });
    }
  }

  async function handleAddContact(
    event: FormEvent<HTMLFormElement>,
  ): Promise<void> {
    event.preventDefault();
    if (decoyUsernameRef.current) {
      setContactError("Unable to reach server.");
      return;
    }
    const account = accountSessionRef.current;
    const registry = peerRegistryRef.current;
    const client = clientRef.current;
    if (!account || !registry || !client || isAddingContact) {
      return;
    }

    const trimmed = contactInput.trim();
    if (!isValidAccountUsername(trimmed)) {
      setContactError(
        "Username must be 3-32 characters (letters, digits, underscores).",
      );
      return;
    }

    setIsAddingContact(true);
    setContactError(null);
    try {
      const added = await account.addContact(trimmed);
      if (accountSessionRef.current !== account) {
        return;
      }
      setContacts(account.getContacts());
      setContactInput("");
      const dmRoomId = getDmRoomId(account.username, added.username);
      client.join(dmRoomId, account.username, () =>
        registry.createHelloEnvelope(dmRoomId),
      );
      handleSelectConversation(dmRoomId);
    } catch (err) {
      setContactError(
        err instanceof Error ? err.message : "Failed to add contact.",
      );
    } finally {
      setIsAddingContact(false);
    }
  }

  async function handleConfirmRemoveContact(): Promise<void> {
    const targetUser = removeConfirmUser;
    const account = accountSessionRef.current;
    const client = clientRef.current;
    if (!targetUser || !account) {
      setRemoveConfirmUser(null);
      return;
    }

    const dmRoomId = await account.removeContact(targetUser);
    if (accountSessionRef.current !== account) {
      return;
    }
    client?.leave(dmRoomId);
    setContacts(account.getContacts());
    setRemoveConfirmUser(null);

    setMessagesByRoom((prev) => {
      const next = { ...prev };
      delete next[dmRoomId];
      return next;
    });
    setUnreadByRoom((prev) => {
      const next = { ...prev };
      delete next[dmRoomId];
      return next;
    });
    setPresenceByRoom((prev) => {
      const next = { ...prev };
      delete next[dmRoomId];
      presenceByRoomRef.current = next;
      return next;
    });
    cleanupRoomCollabState(dmRoomId);
    setSelectedRoomId((prev) => {
      const next = prev === dmRoomId ? null : prev;
      selectedRoomIdRef.current = next;
      return next;
    });
  }

  function handleJoinGroupRoom(roomIdRaw: string): void {
    if (decoyUsernameRef.current) {
      return;
    }
    const account = accountSessionRef.current;
    const registry = peerRegistryRef.current;
    const client = clientRef.current;
    if (!account || !registry || !client) {
      return;
    }

    const validationError = validateGroupRoomId(roomIdRaw);
    if (validationError) {
      setGroupRoomError(validationError);
      return;
    }

    const roomId = roomIdRaw.trim();
    setGroupRoomError(null);
    setErrorBanner(null);
    lastGroupJoinAttemptRef.current = roomId;

    setJoinedGroupRooms((prev) =>
      prev.includes(roomId) ? prev : [...prev, roomId],
    );
    setGroupRoomInput("");

    client.join(roomId, account.username, () =>
      registry.createHelloEnvelope(roomId),
    );
    handleSelectConversation(roomId);
  }

  function handleGroupRoomSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    handleJoinGroupRoom(groupRoomInput);
  }

  function handleLeaveGroupRoom(roomId: string): void {
    clientRef.current?.leave(roomId);
    setJoinedGroupRooms((prev) => prev.filter((id) => id !== roomId));
    setUnreadByRoom((prev) => {
      const next = { ...prev };
      delete next[roomId];
      return next;
    });
    setPresenceByRoom((prev) => {
      const next = { ...prev };
      delete next[roomId];
      presenceByRoomRef.current = next;
      return next;
    });
    cleanupRoomCollabState(roomId);
    setSelectedRoomId((prev) => {
      const next = prev === roomId ? null : prev;
      selectedRoomIdRef.current = next;
      return next;
    });
  }

  async function handleLogout(): Promise<void> {
    clientRef.current?.disconnect();
    resetChatViewState();
    const account = accountSessionRef.current;
    accountSessionRef.current = null;
    decoyUsernameRef.current = null;
    setDecoyUsername(null);
    setAccountSession(null);
    setPendingDecision(null);
    setErrorBanner(null);
    if (account) {
      await account.logout();
    }
  }

  async function handleSaveDuressPassword(
    currentPassword: string,
    duressPassword: string,
    duressPasswordConfirm: string,
  ): Promise<void> {
    const account = accountSessionRef.current;
    if (decoyUsernameRef.current || !account) {
      throw new Error("Current normal password is incorrect.");
    }
    await account.setDuressPassword(
      currentPassword,
      duressPassword,
      duressPasswordConfirm,
    );
  }

  async function handleSendVaultShares(
    vaultId: string,
    threshold: number,
    total: number,
    assignments: ShareAssignment[],
  ): Promise<string[]> {
    const account = accountSessionRef.current;
    const registry = peerRegistryRef.current;
    const client = clientRef.current;
    if (decoyUsernameRef.current || !account || !registry || !client) {
      return [];
    }

    const sentRecipients: string[] = [];
    for (const assignment of assignments) {
      const colonIdx = assignment.share.indexOf(":");
      const shareHex =
        colonIdx >= 0 ? assignment.share.slice(colonIdx + 1) : assignment.share;
      const envelope = await registry.encryptKeyShareEnvelope(
        assignment.roomId,
        assignment.recipientUsername,
        {
          vaultId,
          shareIndex: assignment.shareIndex,
          threshold,
          total,
          shareHex,
        },
      );
      if (client.send(envelope)) {
        sentRecipients.push(assignment.recipientUsername);
      }
    }
    return sentRecipients;
  }

  async function handleOpenVerify(userId: string): Promise<void> {
    const registry = peerRegistryRef.current;
    if (!registry) {
      return;
    }
    const [fp, pendingFp] = await Promise.all([
      registry.getPeerFingerprint(userId),
      registry.getPendingKeyChangeFingerprint(userId),
    ]);
    if ((!fp && !pendingFp) || peerRegistryRef.current !== registry) {
      return;
    }
    const pending = registry.getPendingKeyChange(userId);
    const peerName =
      registry.getKeybook().get(userId)?.displayName ??
      pending?.displayName ??
      userId;
    setVerifyTarget({
      userId,
      peerName,
      fingerprint: fp,
      pendingFingerprint: pendingFp,
      isBlocked: registry.isPeerBlocked(userId),
      keyChangeReason: pending?.reason,
    });
  }

  async function handleMarkVerified(): Promise<void> {
    const registry = peerRegistryRef.current;
    const target = verifyTarget;
    if (!registry || !target) {
      return;
    }
    await registry.markVerified(target.userId);
    await syncSecurityState(registry);
  }

  async function handleAcceptNewKey(userId: string): Promise<void> {
    const registry = peerRegistryRef.current;
    const client = clientRef.current;
    const account = accountSessionRef.current;
    if (!registry || !account) {
      return;
    }
    const shouldSendHello = registry.acceptKeyChange(userId);
    if (!shouldSendHello) {
      return;
    }
    setKeyChangedRoomsByPeer((prev) => {
      if (!(userId in prev)) {
        return prev;
      }
      const next = { ...prev };
      delete next[userId];
      return next;
    });
    await syncSecurityState(registry);
    if (peerRegistryRef.current !== registry) {
      return;
    }

    const targetRooms = new Set<string>();
    if (contacts.some((c) => c.username === userId)) {
      targetRooms.add(getDmRoomId(account.username, userId));
    }
    for (const groupId of joinedGroupRooms) {
      if (presenceByRoomRef.current[groupId]?.includes(userId)) {
        targetRooms.add(groupId);
      }
    }
    if (selectedRoomIdRef.current) {
      targetRooms.add(selectedRoomIdRef.current);
    }

    for (const roomId of targetRooms) {
      const hello = await registry.createHelloEnvelope(roomId);
      if (peerRegistryRef.current === registry) {
        client?.send(hello);
      }
    }
  }

  async function handleKeepOldKey(userId: string): Promise<void> {
    const registry = peerRegistryRef.current;
    if (!registry) {
      return;
    }
    registry.rejectKeyChange(userId);
    setKeyChangedRoomsByPeer((prev) => {
      if (!(userId in prev)) {
        return prev;
      }
      const next = { ...prev };
      delete next[userId];
      return next;
    });
    await syncSecurityState(registry);
  }

  async function sendWhiteboardPayload(
    roomId: string,
    payload: WhiteboardPayload,
  ): Promise<void> {
    if (decoyUsernameRef.current) {
      return;
    }
    const registry = peerRegistryRef.current;
    const account = accountSessionRef.current;
    const client = clientRef.current;
    if (
      !registry ||
      !account ||
      !client ||
      statusRef.current !== "connected"
    ) {
      return;
    }
    const roomPresence = presenceByRoomRef.current[roomId] ?? [];
    const roomRecipients = new Set(
      roomPresence.filter((u) => u !== account.username),
    );
    const { envelope, recipientCount } =
      await registry.encryptWhiteboardMessage(
        roomId,
        payload,
        Date.now(),
        roomRecipients,
      );
    if (peerRegistryRef.current !== registry) {
      return;
    }
    if (recipientCount > 0) {
      client.send(envelope);
    }
  }

  function handleLocalWhiteboardStrokePoint(
    roomId: string,
    strokeId: string,
    color: string,
    width: number,
    point: NormalizedPoint,
  ): void {
    setWhiteboardByRoom((prev) => {
      const current = prev[roomId] ?? { strokes: [], clearedBy: null };
      const nextStrokes = applyWhiteboardPayload(current.strokes, {
        op: "stroke",
        id: strokeId,
        color,
        width,
        points: [point],
      });
      return {
        ...prev,
        [roomId]: {
          strokes: nextStrokes,
          clearedBy: null,
        },
      };
    });
  }

  function handleSendWhiteboardStrokeBatch(
    roomId: string,
    payload: WhiteboardStrokePayload,
  ): void {
    void sendWhiteboardPayload(roomId, payload);
  }

  function handleClearWhiteboard(roomId: string): void {
    const editor =
      accountSessionRef.current?.username ??
      decoyUsernameRef.current ??
      "you";
    setWhiteboardByRoom((prev) => ({
      ...prev,
      [roomId]: {
        strokes: [],
        clearedBy: editor,
      },
    }));
    void sendWhiteboardPayload(roomId, { op: "clear" });
  }

  async function sendCodepadState(
    roomId: string,
    payload: CodepadPayload,
  ): Promise<void> {
    if (decoyUsernameRef.current) {
      return;
    }
    const registry = peerRegistryRef.current;
    const account = accountSessionRef.current;
    const client = clientRef.current;
    if (
      !registry ||
      !account ||
      !client ||
      statusRef.current !== "connected"
    ) {
      return;
    }
    const roomPresence = presenceByRoomRef.current[roomId] ?? [];
    const roomRecipients = new Set(
      roomPresence.filter((u) => u !== account.username),
    );
    const { envelope, recipientCount } = await registry.encryptCodepadMessage(
      roomId,
      payload,
      Date.now(),
      roomRecipients,
    );
    if (peerRegistryRef.current !== registry) {
      return;
    }
    if (recipientCount > 0) {
      client.send(envelope);
    }
  }

  function applyAndScheduleCodepadEdit(
    roomId: string,
    patch: { content?: string; language?: CodepadLanguage },
  ): void {
    const editor =
      accountSessionRef.current?.username ??
      decoyUsernameRef.current ??
      "you";
    const current = codepadByRoomRef.current[roomId] ?? {
      state: createInitialCodepadState(),
      lastSeenRemoteRev: 0,
      lastEditedBy: null,
    };
    const nextState = applyLocalCodepadEdit(
      current.state,
      current.lastSeenRemoteRev,
      patch,
    );
    const nextEntry: RoomCodepadState = {
      state: nextState,
      lastSeenRemoteRev: current.lastSeenRemoteRev,
      lastEditedBy: editor,
    };
    codepadByRoomRef.current = {
      ...codepadByRoomRef.current,
      [roomId]: nextEntry,
    };
    setCodepadByRoom(codepadByRoomRef.current);

    const existingTimer = codepadDebounceTimersRef.current.get(roomId);
    if (existingTimer !== undefined) {
      globalThis.clearTimeout(existingTimer);
    }
    const timer = globalThis.setTimeout(() => {
      codepadDebounceTimersRef.current.delete(roomId);
      const latest = codepadByRoomRef.current[roomId]?.state;
      if (latest) {
        void sendCodepadState(roomId, latest);
      }
    }, CODEPAD_DEBOUNCE_MS);
    codepadDebounceTimersRef.current.set(roomId, timer);
  }

  function handleEditCodepadContent(roomId: string, content: string): void {
    applyAndScheduleCodepadEdit(roomId, { content });
  }

  function handleChangeCodepadLanguage(
    roomId: string,
    language: CodepadLanguage,
  ): void {
    applyAndScheduleCodepadEdit(roomId, { language });
  }

  async function sendCurrentDraft(): Promise<void> {
    // In decoy mode, sending is a silent local-only no-op: nothing is written
    // to storage and nothing is sent over the network.
    if (decoyUsernameRef.current) {
      setDraft("");
      if (composerRef.current) {
        composerRef.current.style.height = "auto";
      }
      return;
    }
    const registry = peerRegistryRef.current;
    const account = accountSessionRef.current;
    const client = clientRef.current;
    const roomId = selectedRoomId;
    if (!roomId || !account || !registry || !client) {
      return;
    }

    if (
      status !== "connected" ||
      draft.trim().length === 0 ||
      draft.length > MAX_MESSAGE_LENGTH
    ) {
      return;
    }

    const dmPeer = getDmPeerFromRoomId(roomId, account.username);
    const roomPresence = presenceByRoomRef.current[roomId] ?? [];
    if (dmPeer && !roomPresence.includes(dmPeer)) {
      return;
    }

    const text = draft;
    const ts = Date.now();
    const expiresAt = ephemeralTtlMs > 0 ? ts + ephemeralTtlMs : undefined;
    const roomRecipients = new Set(
      roomPresence.filter((u) => u !== account.username),
    );
    const { envelope, recipientCount, excludedBlockedPeers } =
      await registry.encryptTextMessage(
        roomId,
        text,
        ts,
        roomRecipients,
        expiresAt,
      );

    if (peerRegistryRef.current !== registry) {
      return;
    }

    if (recipientCount > 0) {
      const sent = client.send(envelope);
      if (!sent) {
        setErrorBanner("Cannot send while disconnected from the relay.");
        return;
      }
    }

    setErrorBanner(null);
    seqRef.current += 1;
    // Honest limit: JavaScript GC and browser DOM copies mean memory cannot be
    // guaranteed wiped on expiry, and screenshots/photos cannot be prevented.
    const ownMessage = createEphemeralMessage({
      id: `${ts}-${seqRef.current}`,
      from: account.username,
      text,
      ts,
      isOwn: true,
      noRecipientsYet:
        recipientCount === 0 && excludedBlockedPeers.length === 0,
      excludedBlockedPeers,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    });

    if (expiresAt !== undefined) {
      setNowMs(ts);
    }

    setMessagesByRoom((prev) => {
      const existing = prev[roomId] ?? account.getRoomHistory(roomId);
      return {
        ...prev,
        [roomId]: [...existing, ownMessage],
      };
    });
    setDraft("");
    if (composerRef.current) {
      composerRef.current.style.height = "auto";
    }
    await account.appendMessage(roomId, ownMessage);
  }

  async function handleSend(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    await sendCurrentDraft();
  }

  function handleComposerKeyDown(
    event: KeyboardEvent<HTMLTextAreaElement>,
  ): void {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      void sendCurrentDraft();
    }
  }

  function handleAttachFileClick(): void {
    if (!selectedRoomId || !selectedDmPeer) {
      return;
    }
    if (decoyUsernameRef.current || status !== "connected") {
      setFileErrorByRoom((prev) => ({
        ...prev,
        [selectedRoomId]: "Cannot send files while disconnected from the relay.",
      }));
      return;
    }
    const roomPresence = presenceByRoomRef.current[selectedRoomId] ?? [];
    if (!roomPresence.includes(selectedDmPeer)) {
      setFileErrorByRoom((prev) => ({
        ...prev,
        [selectedRoomId]: `Cannot send files while ${selectedDmPeer} is offline. Offline file delivery is not supported.`,
      }));
      return;
    }
    const registry = peerRegistryRef.current;
    if (!registry || registry.isPeerBlocked(selectedDmPeer)) {
      setFileErrorByRoom((prev) => ({
        ...prev,
        [selectedRoomId]: `Cannot send files to ${selectedDmPeer}: review the key-change warning first.`,
      }));
      return;
    }
    if (!registry.getKeybook().has(selectedDmPeer)) {
      setFileErrorByRoom((prev) => ({
        ...prev,
        [selectedRoomId]: `Waiting for ${selectedDmPeer}'s public keys before sending files.`,
      }));
      return;
    }

    setFileErrorByRoom((prev) => {
      if (!(selectedRoomId in prev)) {
        return prev;
      }
      const next = { ...prev };
      delete next[selectedRoomId];
      return next;
    });
    fileInputRef.current?.click();
  }

  async function handleFileSelected(
    event: ChangeEvent<HTMLInputElement>,
  ): Promise<void> {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) {
      return;
    }

    const roomId = selectedRoomIdRef.current;
    const account = accountSessionRef.current;
    const registry = peerRegistryRef.current;
    const client = clientRef.current;
    if (!roomId || !account || !registry || !client || decoyUsernameRef.current) {
      return;
    }

    const dmPeer = getDmPeerFromRoomId(roomId, account.username);
    if (!dmPeer) {
      return;
    }

    const roomPresence = presenceByRoomRef.current[roomId] ?? [];
    if (!roomPresence.includes(dmPeer)) {
      setFileErrorByRoom((prev) => ({
        ...prev,
        [roomId]: `Cannot send files while ${dmPeer} is offline. Offline file delivery is not supported.`,
      }));
      return;
    }

    let bytes: Uint8Array;
    let prepared;
    try {
      const buffer = await file.arrayBuffer();
      bytes = new Uint8Array(buffer);
      prepared = await prepareFileChunks({
        fileName: file.name,
        mimeType: file.type,
        bytes,
      });
    } catch (err) {
      setFileErrorByRoom((prev) => ({
        ...prev,
        [roomId]:
          err instanceof Error ? err.message : "Failed to prepare file.",
      }));
      return;
    }

    if (
      peerRegistryRef.current !== registry ||
      accountSessionRef.current !== account
    ) {
      return;
    }

    setFileErrorByRoom((prev) => {
      if (!(roomId in prev)) {
        return prev;
      }
      const next = { ...prev };
      delete next[roomId];
      return next;
    });

    setIsSendingFile(true);
    upsertFileProgress(roomId, {
      id: prepared.fileId,
      direction: "sending",
      fileName: prepared.fileName,
      completedChunks: 0,
      totalChunks: prepared.chunks.length,
    });

    try {
      for (let i = 0; i < prepared.chunks.length; i += 1) {
        const latestPresence = presenceByRoomRef.current[roomId] ?? [];
        if (
          peerRegistryRef.current !== registry ||
          !latestPresence.includes(dmPeer)
        ) {
          throw new Error(
            `File transfer aborted: ${dmPeer} went offline (offline file delivery is not supported).`,
          );
        }

        const envelope = await registry.encryptFileChunkEnvelope(
          roomId,
          dmPeer,
          prepared.chunks[i],
        );
        if (peerRegistryRef.current !== registry) {
          return;
        }
        if (!client.send(envelope)) {
          throw new Error("File transfer aborted: disconnected from the relay.");
        }

        upsertFileProgress(roomId, {
          id: prepared.fileId,
          direction: "sending",
          fileName: prepared.fileName,
          completedChunks: i + 1,
          totalChunks: prepared.chunks.length,
        });

        if (i < prepared.chunks.length - 1) {
          await new Promise<void>((resolve) => {
            globalThis.setTimeout(resolve, FILE_CHUNK_PAUSE_MS);
          });
        }
      }

      if (
        peerRegistryRef.current !== registry ||
        accountSessionRef.current !== account
      ) {
        return;
      }

      const previewUrl =
        prepared.isImage &&
        isAllowedImageType(prepared.fileName, prepared.mimeType)
          ? URL.createObjectURL(
              new Blob([toBufferBytes(bytes)], { type: prepared.mimeType }),
            )
          : undefined;

      const ts = Date.now();
      seqRef.current += 1;
      const msgId = `${ts}-${seqRef.current}`;
      const sessionOnlyNote = `File: ${prepared.fileName} (session only)`;
      const ownMessage = createEphemeralMessage({
        id: msgId,
        from: account.username,
        text: sessionOnlyNote,
        ts,
        isOwn: true,
      });

      setSessionFilesByMsgId((prev) => ({
        ...prev,
        [msgId]: {
          fileName: prepared.fileName,
          mimeType: prepared.mimeType,
          sizeBytes: prepared.sizeBytes,
          sha256: prepared.sha256,
          bytes,
          ...(previewUrl ? { previewUrl } : {}),
        },
      }));

      setMessagesByRoom((prev) => {
        const existing = prev[roomId] ?? account.getRoomHistory(roomId);
        return {
          ...prev,
          [roomId]: [...existing, ownMessage],
        };
      });

      // Persist ONLY the session-only note to encrypted history; file bytes
      // stay strictly in session memory.
      await account.appendMessage(roomId, {
        id: msgId,
        from: account.username,
        text: sessionOnlyNote,
        ts,
        isOwn: true,
      });
    } catch (err) {
      setFileErrorByRoom((prev) => ({
        ...prev,
        [roomId]:
          err instanceof Error ? err.message : "File transfer failed.",
      }));
    } finally {
      removeFileProgress(roomId, prepared.fileId);
      setIsSendingFile(false);
    }
  }

  if (pendingDecision) {
    return (
      <KeyDecisionScreen
        decision={pendingDecision}
        isBusy={isAuthBusy}
        errorBanner={errorBanner}
        onConfirm={handleConfirmDecision}
        onLogout={handleCancelDecision}
      />
    );
  }

  if (!accountSession && !decoyUsername) {
    return (
      <AuthScreen
        mode={authMode}
        onModeChange={(nextMode) => {
          setAuthMode(nextMode);
          setErrorBanner(null);
        }}
        isBusy={isAuthBusy}
        busyMessage={authBusyMessage}
        errorBanner={errorBanner}
        onLogin={handleLogin}
        onRegister={handleRegister}
      />
    );
  }

  const activeUsername = accountSession?.username ?? decoyUsername ?? "";
  const statusLabel =
    status === "reconnecting" && statusDetail ? statusDetail : status;
  const pinnedPeerSet = new Set(pinnedPeers);
  const blockedPeerSet = new Set(blockedPeers);

  const selectedDmPeer = selectedRoomId
    ? getDmPeerFromRoomId(selectedRoomId, activeUsername)
    : null;
  const selectedPresence = selectedRoomId
    ? (presenceByRoom[selectedRoomId] ?? [])
    : [];
  const isSelectedDmOffline =
    selectedDmPeer !== null && !selectedPresence.includes(selectedDmPeer);

  const conversationAlerts = selectedRoomId
    ? blockedPeerAlerts.filter((alert) => {
        if (selectedDmPeer !== null) {
          return alert.userId === selectedDmPeer;
        }
        return (
          selectedPresence.includes(alert.userId) ||
          Boolean(keyChangedRoomsByPeer[alert.userId]?.includes(selectedRoomId))
        );
      })
    : [];

  const savedGroupRoomIds = accountSession
    ? accountSession
        .getKnownGroupRoomIds()
        .filter((id) => !joinedGroupRooms.includes(id))
    : [];

  const onlineVaultContacts: OnlineVaultContact[] = [];
  if (accountSession) {
    for (const contact of contacts) {
      const dmRoomId = getDmRoomId(activeUsername, contact.username);
      const isOnlineInDm = (presenceByRoom[dmRoomId] ?? []).includes(
        contact.username,
      );
      if (
        isOnlineInDm &&
        pinnedPeerSet.has(contact.username) &&
        !blockedPeerSet.has(contact.username)
      ) {
        onlineVaultContacts.push({
          username: contact.username,
          roomId: dmRoomId,
        });
      }
    }
  }

  const showLengthCounter = draft.length >= NEAR_LIMIT_THRESHOLD;
  const activeFileError = selectedRoomId
    ? fileErrorByRoom[selectedRoomId] ?? null
    : null;
  const activeFileProgress = selectedRoomId
    ? fileProgressByRoom[selectedRoomId] ?? []
    : [];

  const activeTab: ConversationTab = selectedRoomId
    ? (activeTabByRoom[selectedRoomId] ?? "chat")
    : "chat";
  const hasConnectedPeersWithKeys = Boolean(
    selectedRoomId &&
      accountSession &&
      peerRegistryRef.current &&
      status === "connected" &&
      selectedPresence.some(
        (userId) =>
          userId !== accountSession.username &&
          pinnedPeerSet.has(userId) &&
          !blockedPeerSet.has(userId),
      ),
  );
  const activeWhiteboard: RoomWhiteboardState = selectedRoomId
    ? (whiteboardByRoom[selectedRoomId] ?? { strokes: [], clearedBy: null })
    : { strokes: [], clearedBy: null };
  const activeCodepad: RoomCodepadState = selectedRoomId
    ? (codepadByRoom[selectedRoomId] ?? {
        state: createInitialCodepadState(),
        lastSeenRemoteRev: 0,
        lastEditedBy: null,
      })
    : {
        state: createInitialCodepadState(),
        lastSeenRemoteRev: 0,
        lastEditedBy: null,
      };

  return (
    <main className="app-shell">
      <section className="chat-layout">
        <header className="chat-header">
          <div className="chat-title-group">
            <h2>
              {selectedRoomId
                ? selectedDmPeer
                  ? `Direct chat: ${selectedDmPeer}`
                  : `Room: ${selectedRoomId}`
                : "E2EE Chat"}
            </h2>
            <span className="account-pill">@{activeUsername}</span>
            <span className={`status-badge status-${status}`}>
              <span className="status-dot" aria-hidden="true" />
              {statusLabel}
            </span>
          </div>

          <div className="header-actions">
            <button
              type="button"
              className={`btn-secondary ${showGroupVault ? "btn-active" : ""}`}
              onClick={() => setShowGroupVault(true)}
            >
              Group Vault
            </button>
            <button
              type="button"
              className={`btn-secondary ${showSettings ? "btn-active" : ""}`}
              onClick={() => setShowSettings(true)}
            >
              Settings
            </button>
            <button
              type="button"
              className={`btn-secondary ${showServerView ? "btn-active" : ""}`}
              aria-pressed={showServerView}
              onClick={() => setShowServerView((prev) => !prev)}
            >
              Show what the server sees
            </button>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => void handleLogout()}
            >
              Log out
            </button>
          </div>
        </header>

        <div className="chat-body">
          <aside className="users-sidebar" aria-label="Contacts and rooms">
            <div className="sidebar-section">
              <div className="sidebar-section-header">
                <h3>
                  Contacts ({contacts.length}/{MAX_CONTACTS})
                </h3>
              </div>

              <form
                className="sidebar-inline-form"
                onSubmit={(e) => void handleAddContact(e)}
              >
                <input
                  type="text"
                  className="sidebar-input"
                  aria-label="Add contact username"
                  placeholder="Add contact..."
                  maxLength={32}
                  value={contactInput}
                  onChange={(e) => {
                    setContactError(null);
                    setContactInput(e.target.value);
                  }}
                  disabled={isAddingContact}
                />
                <button
                  type="submit"
                  className="btn-secondary"
                  disabled={!contactInput.trim() || isAddingContact}
                >
                  {isAddingContact ? "..." : "Add"}
                </button>
              </form>

              {contactError && (
                <p className="sidebar-error" role="alert">
                  {contactError}
                </p>
              )}

              {contacts.length === 0 ? (
                <p className="sidebar-empty">No contacts yet.</p>
              ) : (
                <ul className="users-list">
                  {contacts.map((contact) => {
                    const dmRoomId = getDmRoomId(
                      activeUsername,
                      contact.username,
                    );
                    const isOnline = (
                      presenceByRoom[dmRoomId] ?? []
                    ).includes(contact.username);
                    const isSelected = selectedRoomId === dmRoomId;
                    const unread = unreadByRoom[dmRoomId] ?? 0;
                    const isBlocked = blockedPeerSet.has(contact.username);
                    const isPinned = pinnedPeerSet.has(contact.username);
                    const isVerified = Boolean(verifiedPeers[contact.username]);
                    const canOpenVerify = isPinned || isBlocked;

                    return (
                      <li
                        key={contact.username}
                        className={`user-item contact-item ${isSelected ? "selected" : ""} ${isBlocked ? "blocked" : ""}`}
                      >
                        <button
                          type="button"
                          className="contact-select-btn"
                          onClick={() => handleSelectConversation(dmRoomId)}
                        >
                          <span
                            className={`user-presence-dot ${isOnline ? "online" : "offline"}`}
                            aria-label={isOnline ? "Online" : "Offline"}
                          />
                          <span
                            className={`user-name ${isBlocked ? "peer-name-blocked" : ""}`}
                          >
                            {contact.username}
                          </span>
                          {unread > 0 && (
                            <span
                              className="unread-badge"
                              aria-label={`${unread} unread messages`}
                            >
                              {unread}
                            </span>
                          )}
                        </button>

                        <div className="contact-item-meta">
                          {isBlocked ? (
                            <span className="verify-badge blocked">
                              Key changed
                            </span>
                          ) : isVerified ? (
                            <span className="verify-badge verified">
                              Verified
                            </span>
                          ) : (
                            <span className="verify-badge unverified">
                              Not verified
                            </span>
                          )}

                          <button
                            type="button"
                            className="btn-verify"
                            disabled={!canOpenVerify}
                            title={
                              canOpenVerify
                                ? `Verify ${contact.username}'s safety fingerprint`
                                : "Waiting for peer public keys"
                            }
                            onClick={() =>
                              void handleOpenVerify(contact.username)
                            }
                          >
                            Verify
                          </button>

                          <button
                            type="button"
                            className="btn-remove-contact"
                            aria-label={`Remove ${contact.username}`}
                            title={`Remove ${contact.username}`}
                            onClick={() =>
                              setRemoveConfirmUser(contact.username)
                            }
                          >
                            Remove
                          </button>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div className="sidebar-section">
              <div className="sidebar-section-header">
                <h3>Group rooms</h3>
              </div>

              <form
                className="sidebar-inline-form"
                onSubmit={handleGroupRoomSubmit}
              >
                <input
                  type="text"
                  className="sidebar-input"
                  aria-label="Join group room"
                  placeholder="Room name..."
                  maxLength={64}
                  value={groupRoomInput}
                  onChange={(e) => {
                    setGroupRoomError(null);
                    setGroupRoomInput(e.target.value);
                  }}
                />
                <button
                  type="submit"
                  className="btn-secondary"
                  disabled={!groupRoomInput.trim()}
                >
                  Join
                </button>
              </form>

              {groupRoomError && (
                <p className="sidebar-error" role="alert">
                  {groupRoomError}
                </p>
              )}

              {joinedGroupRooms.length > 0 && (
                <ul className="users-list">
                  {joinedGroupRooms.map((roomId) => {
                    const isSelected = selectedRoomId === roomId;
                    const memberCount = (presenceByRoom[roomId] ?? []).length;
                    const unread = unreadByRoom[roomId] ?? 0;
                    return (
                      <li
                        key={roomId}
                        className={`user-item group-room-item ${isSelected ? "selected" : ""}`}
                      >
                        <button
                          type="button"
                          className="contact-select-btn"
                          onClick={() => handleSelectConversation(roomId)}
                        >
                          <span className="user-name"># {roomId}</span>
                          <span className="room-count-pill">
                            {memberCount}/6
                          </span>
                          {unread > 0 && (
                            <span
                              className="unread-badge"
                              aria-label={`${unread} unread messages`}
                            >
                              {unread}
                            </span>
                          )}
                        </button>
                        <button
                          type="button"
                          className="btn-remove-contact"
                          onClick={() => handleLeaveGroupRoom(roomId)}
                        >
                          Leave
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}

              {savedGroupRoomIds.length > 0 && (
                <div className="saved-group-rooms">
                  <span className="field-hint">Saved history:</span>
                  <div className="saved-room-chips">
                    {savedGroupRoomIds.map((roomId) => (
                      <button
                        key={roomId}
                        type="button"
                        className="btn-secondary btn-compact"
                        onClick={() => handleJoinGroupRoom(roomId)}
                      >
                        # {roomId}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </aside>

          <div className="chat-main">
            {errorBanner && (
              <div
                className="error-banner"
                role="alert"
                style={{ margin: "12px 18px 0" }}
              >
                {errorBanner}
              </div>
            )}

            {conversationAlerts.map((alert) => (
              <KeyChangeBanner
                key={alert.userId}
                alert={alert}
                onAcceptNewKey={(id) => void handleAcceptNewKey(id)}
                onKeepOldKey={(id) => void handleKeepOldKey(id)}
              />
            ))}

            {selectedRoomId && !selectedDmPeer && (
              <div className="group-members-bar">
                <span className="group-members-label">
                  Online ({selectedPresence.length}/6):
                </span>
                <div className="group-members-chips">
                  {selectedPresence.map((member) => {
                    const isSelf = member === activeUsername;
                    const isBlocked = blockedPeerSet.has(member);
                    const isPinned = pinnedPeerSet.has(member);
                    const isVerified = Boolean(verifiedPeers[member]);
                    const canVerify = isPinned || isBlocked;

                    return (
                      <div
                        key={member}
                        className={`group-member-chip ${isBlocked ? "blocked" : ""}`}
                      >
                        <span className="user-presence-dot online" />
                        <span className={isBlocked ? "peer-name-blocked" : ""}>
                          {member}
                          {isSelf ? " (you)" : ""}
                        </span>
                        {!isSelf && (
                          <>
                            <span
                              className={`verify-badge ${
                                isBlocked
                                  ? "blocked"
                                  : isVerified
                                    ? "verified"
                                    : "unverified"
                              }`}
                            >
                              {isBlocked
                                ? "Key changed"
                                : isVerified
                                  ? "Verified"
                                  : "Not verified"}
                            </span>
                            <button
                              type="button"
                              className="btn-verify"
                              disabled={!canVerify}
                              onClick={() => void handleOpenVerify(member)}
                            >
                              Verify
                            </button>
                          </>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {!selectedRoomId ? (
              <div className="message-list">
                <p className="empty-messages">
                  Select a contact on the left or join a group room to start
                  chatting.
                </p>
              </div>
            ) : (
              <>
                <div
                  className="collab-tabs"
                  role="tablist"
                  aria-label="Conversation views"
                >
                  {(
                    [
                      { id: "chat", label: "Chat", hasDot: false },
                      {
                        id: "whiteboard",
                        label: "Whiteboard",
                        hasDot: Boolean(unreadWhiteboardByRoom[selectedRoomId]),
                      },
                      {
                        id: "codepad",
                        label: "Code pad",
                        hasDot: Boolean(unreadCodepadByRoom[selectedRoomId]),
                      },
                    ] as const
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={activeTab === tab.id}
                      className={`collab-tab ${activeTab === tab.id ? "active" : ""}`}
                      onClick={() => handleSelectTab(selectedRoomId, tab.id)}
                    >
                      <span>{tab.label}</span>
                      {tab.hasDot && (
                        <span
                          className="collab-tab-dot"
                          aria-label={`New ${tab.label.toLowerCase()} activity`}
                        />
                      )}
                    </button>
                  ))}
                </div>

                {activeTab === "chat" && (
                  <>
                    {isSelectedDmOffline && selectedDmPeer && (
                      <div
                        className="warning-banner offline-dm-banner"
                        role="status"
                      >
                        {selectedDmPeer} is offline. Messages and files can only
                        be delivered when both of you are online (offline file
                        delivery is not supported).
                      </div>
                    )}

                    {activeFileError && selectedRoomId && (
                      <div
                        className="error-banner file-error-banner"
                        role="alert"
                      >
                        <span>{activeFileError}</span>
                        <button
                          type="button"
                          className="btn-secondary btn-compact"
                          onClick={() =>
                            setFileErrorByRoom((prev) => {
                              const next = { ...prev };
                              delete next[selectedRoomId];
                              return next;
                            })
                          }
                        >
                          Dismiss
                        </button>
                      </div>
                    )}

                    {activeFileProgress.length > 0 && (
                      <div className="file-progress-stack" aria-live="polite">
                        {activeFileProgress.map((item) => {
                          const pct =
                            item.totalChunks > 0
                              ? Math.round(
                                  (item.completedChunks / item.totalChunks) *
                                    100,
                                )
                              : 0;
                          return (
                            <div key={item.id} className="file-progress-item">
                              <div className="file-progress-header">
                                <span>
                                  {item.direction === "sending"
                                    ? `Sending ${item.fileName}`
                                    : `Receiving ${item.fileName}`}
                                </span>
                                <span className="file-progress-stats">
                                  {`${item.completedChunks}/${item.totalChunks} chunks (${pct}%)`}
                                </span>
                              </div>
                              <progress
                                className="file-progress-bar"
                                value={item.completedChunks}
                                max={item.totalChunks}
                              />
                            </div>
                          );
                        })}
                      </div>
                    )}

                    <div className="message-list">
                      {activeMessages.length === 0 ? (
                        <p className="empty-messages">
                          No messages yet. Say hello to start chatting.
                        </p>
                      ) : (
                        activeMessages.map((msg) => {
                          const sessionFile = sessionFilesByMsgId[msg.id];
                          return (
                            <div
                              key={msg.id}
                              className={`message-row ${msg.isOwn ? "own" : ""}`}
                            >
                              <div className="message-meta">
                                <span>
                                  {msg.isOwn ? `${msg.from} (you)` : msg.from}
                                </span>
                                <span>{formatTime(msg.ts)}</span>
                                {msg.expiresAt !== undefined && (
                                  <span
                                    className="ephemeral-countdown"
                                    title="Self-destructing message (never saved to disk)"
                                  >
                                    {`⏱ ${formatRemainingCountdown(msg.expiresAt, nowMs)}`}
                                  </span>
                                )}
                                {msg.noRecipientsYet && (
                                  <span className="no-recipients-tag">
                                    no recipients yet
                                  </span>
                                )}
                              </div>
                              <div className="message-bubble">
                                {sessionFile ? (
                                  <FileMessageCard file={sessionFile} />
                                ) : (
                                  <MessageContent
                                    text={getMessageDisplayText(msg)}
                                  />
                                )}
                              </div>
                              {msg.isOwn &&
                                msg.excludedBlockedPeers &&
                                msg.excludedBlockedPeers.length > 0 && (
                                  <div className="blocked-delivery-note">
                                    not delivered to{" "}
                                    {msg.excludedBlockedPeers.join(", ")}: key
                                    changed, review the warning
                                  </div>
                                )}
                            </div>
                          );
                        })
                      )}
                      <div ref={messagesEndRef} />
                    </div>
                  </>
                )}

                {activeTab === "whiteboard" && (
                  <WhiteboardPanel
                    roomId={selectedRoomId}
                    strokes={activeWhiteboard.strokes}
                    clearedBy={activeWhiteboard.clearedBy}
                    hasConnectedPeers={hasConnectedPeersWithKeys}
                    onLocalStrokePoint={handleLocalWhiteboardStrokePoint}
                    onSendStrokeBatch={handleSendWhiteboardStrokeBatch}
                    onClearBoard={handleClearWhiteboard}
                  />
                )}

                {activeTab === "codepad" && (
                  <CodepadPanel
                    roomId={selectedRoomId}
                    state={activeCodepad.state}
                    lastEditedBy={activeCodepad.lastEditedBy}
                    hasConnectedPeers={hasConnectedPeersWithKeys}
                    onEditContent={handleEditCodepadContent}
                    onChangeLanguage={handleChangeCodepadLanguage}
                  />
                )}
              </>
            )}

            {showServerView && (
              <section
                className="server-inspector"
                aria-label="What the server sees"
              >
                <div className="server-inspector-header">
                  <strong>
                    What the server sees (last {wireFrames.length}/20 frames)
                  </strong>
                  <span>Opaque ciphertext &amp; metadata only</span>
                </div>
                {wireFrames.length === 0 ? (
                  <p className="server-inspector-empty">
                    No WebSocket envelopes sent or received yet.
                  </p>
                ) : (
                  <ul className="server-frame-list">
                    {wireFrames.map((frame) => {
                      const wrappedIds = Object.keys(
                        frame.envelope.wrappedKeys ?? {},
                      );
                      return (
                        <li key={frame.id} className="server-frame-item">
                          <span
                            className={`frame-dir frame-dir-${frame.direction}`}
                          >
                            {frame.direction}
                          </span>
                          <span>
                            <b>room:</b> {frame.envelope.roomId}
                          </span>
                          <span>
                            <b>type:</b> {frame.envelope.type}
                          </span>
                          <span>
                            <b>from:</b> {frame.envelope.from}
                          </span>
                          <span className="frame-mono">
                            <b>ct:</b>{" "}
                            {frame.envelope.ct
                              ? truncateText(frame.envelope.ct, 40)
                              : "(empty)"}
                          </span>
                          <span className="frame-mono">
                            <b>wrappedKeys:</b>{" "}
                            {wrappedIds.length > 0
                              ? `[${wrappedIds.join(", ")}]`
                              : "[]"}
                          </span>
                          <span className="frame-mono">
                            <b>sig:</b>{" "}
                            {frame.envelope.sig
                              ? truncateText(frame.envelope.sig, 24)
                              : "(none)"}
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </section>
            )}

            {selectedRoomId && activeTab === "chat" && (
              <form
                className="composer"
                onSubmit={(e) => void handleSend(e)}
              >
                <textarea
                  ref={composerRef}
                  className="composer-input composer-textarea"
                  rows={1}
                  placeholder={
                    isSelectedDmOffline && selectedDmPeer
                      ? `${selectedDmPeer} is offline`
                      : "Type a message (Shift+Enter for newline)..."
                  }
                  maxLength={MAX_MESSAGE_LENGTH}
                  value={draft}
                  disabled={isSelectedDmOffline}
                  onKeyDown={handleComposerKeyDown}
                  onChange={(e) => {
                    setDraft(e.target.value);
                    e.target.style.height = "auto";
                    e.target.style.height = `${Math.min(e.target.scrollHeight, 140)}px`;
                  }}
                  autoFocus
                />
                {showLengthCounter && (
                  <span
                    className={`char-counter ${
                      draft.length >= MAX_MESSAGE_LENGTH ? "at-limit" : ""
                    }`}
                  >
                    {draft.length}/{MAX_MESSAGE_LENGTH}
                  </span>
                )}
                {selectedDmPeer !== null && (
                  <>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept={FILE_ACCEPT_ATTRIBUTE}
                      className="sr-only-file-input"
                      aria-label="Choose file to attach"
                      onChange={(e) => void handleFileSelected(e)}
                    />
                    <button
                      type="button"
                      className="btn-secondary"
                      disabled={isSendingFile}
                      title={
                        isSelectedDmOffline
                          ? `${selectedDmPeer} is offline (offline file delivery is not supported)`
                          : "Attach file (max 256 KB: png, jpg, gif, webp, pdf, java, py, txt)"
                      }
                      onClick={handleAttachFileClick}
                    >
                      {isSendingFile ? "Sending file..." : "Attach file"}
                    </button>
                  </>
                )}
                <select
                  aria-label="Self-destruct timer"
                  title="Self-destruct timer"
                  className={`composer-timer-select ${ephemeralTtlMs > 0 ? "active" : ""}`}
                  value={ephemeralTtlMs}
                  disabled={isSelectedDmOffline}
                  onChange={(e) =>
                    setEphemeralTtlMs(
                      Number(e.target.value) as EphemeralDurationMs,
                    )
                  }
                >
                  {EPHEMERAL_TIMER_OPTIONS.map((opt) => (
                    <option key={opt.ms} value={opt.ms}>
                      {opt.label}
                    </option>
                  ))}
                </select>
                <button
                  className="btn-primary"
                  type="submit"
                  disabled={
                    status !== "connected" ||
                    isSelectedDmOffline ||
                    draft.trim().length === 0 ||
                    draft.length > MAX_MESSAGE_LENGTH
                  }
                >
                  Send
                </button>
              </form>
            )}
          </div>
        </div>
      </section>

      {showSettings && (
        <SettingsModal
          username={activeUsername}
          onSaveDuressPassword={handleSaveDuressPassword}
          onClose={() => setShowSettings(false)}
        />
      )}

      {showGroupVault && (
        <GroupVaultModal
          onlineContacts={onlineVaultContacts}
          receivedShares={receivedShares}
          onSendShares={handleSendVaultShares}
          onClose={() => setShowGroupVault(false)}
        />
      )}

      {verifyTarget && (
        <VerifyPeerModal
          peerName={verifyTarget.peerName}
          fingerprint={verifyTarget.fingerprint}
          pendingFingerprint={verifyTarget.pendingFingerprint}
          isVerified={Boolean(verifiedPeers[verifyTarget.userId])}
          isBlocked={verifyTarget.isBlocked}
          keyChangeReason={verifyTarget.keyChangeReason}
          onMarkVerified={() => void handleMarkVerified()}
          onAcceptNewKey={() => void handleAcceptNewKey(verifyTarget.userId)}
          onKeepOldKey={() => void handleKeepOldKey(verifyTarget.userId)}
          onClose={() => setVerifyTarget(null)}
        />
      )}

      {removeConfirmUser && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="remove-contact-title"
        >
          <div className="verify-modal">
            <h3 id="remove-contact-title">Remove {removeConfirmUser}?</h3>
            <p className="verify-instructions">
              This removes {removeConfirmUser} from your contacts and deletes
              your local chat history with them on this device.
            </p>
            <div className="verify-modal-actions verify-modal-decision-actions">
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setRemoveConfirmUser(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-danger"
                onClick={() => void handleConfirmRemoveContact()}
              >
                Remove contact
              </button>
            </div>
          </div>
        </div>
      )}
    </main>
  );
}

export default App;
