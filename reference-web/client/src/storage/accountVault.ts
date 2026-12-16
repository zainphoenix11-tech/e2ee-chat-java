import {
  decryptRecord,
  deriveVaultKey,
  encryptRecord,
  type DuressHashRecord,
  type EncryptedVaultRecord,
} from "../crypto/index.ts";
import {
  accountDbExists,
  deleteStoreValue,
  readAllStoreEntries,
  readStoreValue,
  STORE_IDENTITY,
  STORE_META,
  STORE_VAULT,
  StorageError,
  writeStoreEntries,
  writeStoreValue,
} from "./accountDb.ts";

/**
 * High-level encrypted local vault and identity persistence per account.
 *
 * Storage layout inside `e2ee-chat-account:<username>`:
 * - `"meta"`: plaintext `vault-salt` (Uint8Array) and AES-GCM encrypted check
 *   record `vault-ok` used to verify the user's password locally.
 * - `"identity"`: non-extractable RSA-OAEP & ECDSA P-256 `CryptoKeyPair`s
 *   plus their exported SPKI Base64 strings.
 * - `"vault"`: AES-GCM encrypted records (`history:<roomId>`, `pinned-peers`,
 *   `verified-fingerprints`, `replay-cache`), each bound to its record name via
 *   AES-GCM `additionalData` so records cannot be swapped across names.
 */

export const MAX_HISTORY_MESSAGES_PER_ROOM = 1000;
export const MAX_REPLAY_CACHE_SIGNATURES = 2000;
export const MAX_CONTACTS = 100;
export const MAX_RECEIVED_SHARES = 200;

export const META_KEY_VAULT_SALT = "vault-salt";
export const META_KEY_VAULT_OK = "vault-ok";
export const META_KEY_DURESS_HASH = "duress-hash";
export const IDENTITY_KEY_PAIR_RECORD = "keys";
export const VAULT_KEY_PINNED_PEERS = "pinned-peers";
export const VAULT_KEY_VERIFIED_FINGERPRINTS = "verified-fingerprints";
export const VAULT_KEY_REPLAY_CACHE = "replay-cache";
export const VAULT_KEY_CONTACTS = "contacts";
export const VAULT_KEY_RECEIVED_SHARES = "received-shares";
export const VAULT_HISTORY_PREFIX = "history:";

export interface StoredIdentity {
  rsaKeyPair: CryptoKeyPair;
  ecdsaKeyPair: CryptoKeyPair;
  rsaSpkiB64: string;
  ecdsaSpkiB64: string;
}

export interface StoredChatMessage {
  id: string;
  from: string;
  text: string;
  ts: number;
  isOwn: boolean;
  noRecipientsYet?: boolean;
  excludedBlockedPeers?: string[];
  /** Self-destruct timestamp (Feature 3.1): messages carrying `expiresAt` are NEVER written to IndexedDB. */
  expiresAt?: number;
}

export interface PinnedPeerRecord {
  displayName: string;
  rsaSpkiB64: string;
  ecdsaSpkiB64: string;
}

export type PinnedPeersMap = Record<string, PinnedPeerRecord>;
export type VerifiedFingerprintsMap = Record<string, string>;

export interface DirectoryKeys {
  rsaSpkiB64: string;
  ecdsaSpkiB64: string;
}

export interface StoredContact {
  username: string;
  directoryKeys: DirectoryKeys;
  addedAt: number;
}

export interface StoredReceivedShare {
  id: string;
  vaultId: string;
  share: string;
  shareIndex: number;
  threshold: number;
  total: number;
  from: string;
  receivedAt: number;
}

export interface UnlockedVaultData {
  identity: StoredIdentity;
  roomHistories: Record<string, StoredChatMessage[]>;
  pinnedPeers: PinnedPeersMap;
  verifiedFingerprints: VerifiedFingerprintsMap;
  replayCache: string[];
  contacts: StoredContact[];
  receivedShares: StoredReceivedShare[];
}

export interface LocalAccountInspection {
  identity: StoredIdentity | null;
  vaultSalt: Uint8Array | null;
  vaultOk: EncryptedVaultRecord | null;
}

interface VaultCheckPayload {
  ok: true;
}

function isValidStoredIdentity(value: unknown): value is StoredIdentity {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.rsaSpkiB64 === "string" &&
    candidate.rsaSpkiB64.length > 0 &&
    typeof candidate.ecdsaSpkiB64 === "string" &&
    candidate.ecdsaSpkiB64.length > 0 &&
    typeof candidate.rsaKeyPair === "object" &&
    candidate.rsaKeyPair !== null &&
    typeof candidate.ecdsaKeyPair === "object" &&
    candidate.ecdsaKeyPair !== null
  );
}

function normalizeVaultSalt(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array && value.byteLength > 0) {
    return value;
  }
  if (ArrayBuffer.isView(value) && value.byteLength > 0) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  return null;
}

/**
 * Guard against writing self-destructing messages (`expiresAt` present) to
 * persistent storage. Ephemeral messages must exist strictly in volatile memory
 * so they vanish when their timer expires or the tab closes.
 */
function sanitizePersistableMessages(
  messages: readonly StoredChatMessage[],
): StoredChatMessage[] {
  const persistable = messages.filter(
    (msg) => msg.expiresAt === undefined || msg.expiresAt === null,
  );
  if (persistable.length <= MAX_HISTORY_MESSAGES_PER_ROOM) {
    return persistable.map((msg) => ({ ...msg }));
  }
  return persistable
    .slice(persistable.length - MAX_HISTORY_MESSAGES_PER_ROOM)
    .map((msg) => ({ ...msg }));
}

function isValidStoredContact(value: unknown): value is StoredContact {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  if (
    typeof candidate.username !== "string" ||
    candidate.username.trim().length === 0 ||
    typeof candidate.addedAt !== "number" ||
    typeof candidate.directoryKeys !== "object" ||
    candidate.directoryKeys === null ||
    Array.isArray(candidate.directoryKeys)
  ) {
    return false;
  }
  const dk = candidate.directoryKeys as Record<string, unknown>;
  return (
    typeof dk.rsaSpkiB64 === "string" &&
    dk.rsaSpkiB64.length > 0 &&
    typeof dk.ecdsaSpkiB64 === "string" &&
    dk.ecdsaSpkiB64.length > 0
  );
}

function sanitizeContacts(contacts: readonly StoredContact[]): StoredContact[] {
  const seen = new Set<string>();
  const out: StoredContact[] = [];
  for (const contact of contacts) {
    if (!isValidStoredContact(contact)) {
      continue;
    }
    const canonical = contact.username.trim().toLowerCase();
    if (seen.has(canonical)) {
      continue;
    }
    seen.add(canonical);
    out.push({
      username: canonical,
      directoryKeys: {
        rsaSpkiB64: contact.directoryKeys.rsaSpkiB64,
        ecdsaSpkiB64: contact.directoryKeys.ecdsaSpkiB64,
      },
      addedAt: contact.addedAt,
    });
    if (out.length >= MAX_CONTACTS) {
      break;
    }
  }
  return out;
}

function isValidStoredReceivedShare(value: unknown): value is StoredReceivedShare {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const c = value as Record<string, unknown>;
  return (
    typeof c.id === "string" &&
    c.id.length > 0 &&
    typeof c.vaultId === "string" &&
    c.vaultId.length > 0 &&
    typeof c.share === "string" &&
    c.share.length > 0 &&
    typeof c.shareIndex === "number" &&
    Number.isInteger(c.shareIndex) &&
    typeof c.threshold === "number" &&
    Number.isInteger(c.threshold) &&
    typeof c.total === "number" &&
    Number.isInteger(c.total) &&
    typeof c.from === "string" &&
    c.from.length > 0 &&
    typeof c.receivedAt === "number"
  );
}

function sanitizeReceivedShares(
  shares: readonly StoredReceivedShare[],
): StoredReceivedShare[] {
  const seen = new Set<string>();
  const out: StoredReceivedShare[] = [];
  for (const item of shares) {
    if (!isValidStoredReceivedShare(item)) {
      continue;
    }
    const dedupeKey = `${item.vaultId}:${item.shareIndex}:${item.from}`;
    if (seen.has(dedupeKey)) {
      continue;
    }
    seen.add(dedupeKey);
    out.push({ ...item });
  }
  if (out.length > MAX_RECEIVED_SHARES) {
    return out.slice(out.length - MAX_RECEIVED_SHARES);
  }
  return out;
}

export function getHistoryRecordName(roomId: string): string {
  return `${VAULT_HISTORY_PREFIX}${roomId}`;
}

/**
 * Inspects an account's local database without unlocking encrypted records.
 * Used at login to check whether local identity keys exist and match the server.
 */
export async function inspectLocalAccount(
  username: string,
): Promise<LocalAccountInspection> {
  const [rawIdentity, rawSalt, rawVaultOk] = await Promise.all([
    readStoreValue<unknown>(username, STORE_IDENTITY, IDENTITY_KEY_PAIR_RECORD),
    readStoreValue<unknown>(username, STORE_META, META_KEY_VAULT_SALT),
    readStoreValue<unknown>(username, STORE_META, META_KEY_VAULT_OK),
  ]);

  const identity = isValidStoredIdentity(rawIdentity) ? rawIdentity : null;
  const vaultSalt = normalizeVaultSalt(rawSalt);
  const vaultOk =
    typeof rawVaultOk === "object" &&
    rawVaultOk !== null &&
    typeof (rawVaultOk as Record<string, unknown>).iv === "string" &&
    typeof (rawVaultOk as Record<string, unknown>).ct === "string"
      ? (rawVaultOk as EncryptedVaultRecord)
      : null;

  return { identity, vaultSalt, vaultOk };
}

/**
 * Writes the initial per-account identity keys, vault salt, and encrypted
 * `"vault-ok"` sentinel to IndexedDB (called on registration or new-device setup).
 */
export async function initializeAccountStorage(
  username: string,
  vaultKey: CryptoKey,
  vaultSalt: Uint8Array,
  identity: StoredIdentity,
): Promise<void> {
  const vaultOk = await encryptRecord(vaultKey, META_KEY_VAULT_OK, {
    ok: true,
  } satisfies VaultCheckPayload);

  await writeStoreEntries(username, [
    {
      storeName: STORE_META,
      key: META_KEY_VAULT_SALT,
      value: new Uint8Array(vaultSalt),
    },
    {
      storeName: STORE_META,
      key: META_KEY_VAULT_OK,
      value: vaultOk,
    },
    {
      storeName: STORE_IDENTITY,
      key: IDENTITY_KEY_PAIR_RECORD,
      value: identity,
    },
  ]);
}

/**
 * Verifies the `"vault-ok"` check record with `vaultKey` and decrypts all local
 * vault state. Returns `null` if `vaultKey` is wrong or `"vault-ok"` fails
 * authentication (never throws on wrong password).
 */
export async function unlockAccountVault(
  username: string,
  vaultKey: CryptoKey,
): Promise<UnlockedVaultData | null> {
  const inspection = await inspectLocalAccount(username);
  if (!inspection.identity || !inspection.vaultOk) {
    throw new StorageError(
      "Local account keys or vault metadata are incomplete or missing.",
    );
  }

  const check = await decryptRecord<VaultCheckPayload>(
    vaultKey,
    META_KEY_VAULT_OK,
    inspection.vaultOk,
  );
  if (!check || check.ok !== true) {
    return null;
  }

  const vaultEntries = await readAllStoreEntries(username, STORE_VAULT);
  const roomHistories: Record<string, StoredChatMessage[]> = {};
  let pinnedPeers: PinnedPeersMap = {};
  let verifiedFingerprints: VerifiedFingerprintsMap = {};
  let replayCache: string[] = [];
  let contacts: StoredContact[] = [];
  let receivedShares: StoredReceivedShare[] = [];

  for (const { key, value } of vaultEntries) {
    if (key === VAULT_KEY_PINNED_PEERS) {
      const parsed = await decryptRecord<PinnedPeersMap>(
        vaultKey,
        VAULT_KEY_PINNED_PEERS,
        value,
      );
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        pinnedPeers = parsed;
      }
      continue;
    }

    if (key === VAULT_KEY_VERIFIED_FINGERPRINTS) {
      const parsed = await decryptRecord<VerifiedFingerprintsMap>(
        vaultKey,
        VAULT_KEY_VERIFIED_FINGERPRINTS,
        value,
      );
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        verifiedFingerprints = parsed;
      }
      continue;
    }

    if (key === VAULT_KEY_REPLAY_CACHE) {
      const parsed = await decryptRecord<string[]>(
        vaultKey,
        VAULT_KEY_REPLAY_CACHE,
        value,
      );
      if (Array.isArray(parsed)) {
        replayCache = parsed
          .filter((item): item is string => typeof item === "string")
          .slice(-MAX_REPLAY_CACHE_SIGNATURES);
      }
      continue;
    }

    if (key === VAULT_KEY_CONTACTS) {
      const parsed = await decryptRecord<StoredContact[]>(
        vaultKey,
        VAULT_KEY_CONTACTS,
        value,
      );
      if (Array.isArray(parsed)) {
        contacts = sanitizeContacts(parsed);
      }
      continue;
    }

    if (key === VAULT_KEY_RECEIVED_SHARES) {
      const parsed = await decryptRecord<StoredReceivedShare[]>(
        vaultKey,
        VAULT_KEY_RECEIVED_SHARES,
        value,
      );
      if (Array.isArray(parsed)) {
        receivedShares = sanitizeReceivedShares(parsed);
      }
      continue;
    }

    if (key.startsWith(VAULT_HISTORY_PREFIX)) {
      const roomId = key.slice(VAULT_HISTORY_PREFIX.length);
      if (!roomId) {
        continue;
      }
      const parsed = await decryptRecord<StoredChatMessage[]>(
        vaultKey,
        key,
        value,
      );
      if (Array.isArray(parsed)) {
        roomHistories[roomId] = sanitizePersistableMessages(parsed);
      }
    }
  }

  return {
    identity: inspection.identity,
    roomHistories,
    pinnedPeers,
    verifiedFingerprints,
    replayCache,
    contacts,
    receivedShares,
  };
}

/**
 * Encrypts and stores a room's message history (capped at the last 1,000
 * messages). Any message carrying `expiresAt` is stripped and never written.
 */
export async function saveRoomHistory(
  username: string,
  vaultKey: CryptoKey,
  roomId: string,
  messages: readonly StoredChatMessage[],
): Promise<StoredChatMessage[]> {
  // Never write self-destructing messages (`expiresAt` set) to IndexedDB.
  const sanitized = sanitizePersistableMessages(messages);
  const recordName = getHistoryRecordName(roomId);
  const encrypted = await encryptRecord(vaultKey, recordName, sanitized);
  await writeStoreValue(username, STORE_VAULT, recordName, encrypted);
  return sanitized;
}

/**
 * Appends a single message to a room's persisted history unless it carries an
 * `expiresAt` self-destruct timestamp.
 */
export async function appendRoomMessage(
  username: string,
  vaultKey: CryptoKey,
  roomId: string,
  message: StoredChatMessage,
  existingMessages: readonly StoredChatMessage[],
): Promise<StoredChatMessage[]> {
  // Guard: self-destructing messages (`expiresAt`) must NEVER be written to storage.
  if (message.expiresAt !== undefined && message.expiresAt !== null) {
    return sanitizePersistableMessages(existingMessages);
  }
  return saveRoomHistory(username, vaultKey, roomId, [
    ...existingMessages,
    message,
  ]);
}

export async function savePinnedPeers(
  username: string,
  vaultKey: CryptoKey,
  pinnedPeers: PinnedPeersMap,
): Promise<void> {
  const encrypted = await encryptRecord(
    vaultKey,
    VAULT_KEY_PINNED_PEERS,
    pinnedPeers,
  );
  await writeStoreValue(
    username,
    STORE_VAULT,
    VAULT_KEY_PINNED_PEERS,
    encrypted,
  );
}

export async function saveVerifiedFingerprints(
  username: string,
  vaultKey: CryptoKey,
  verifiedFingerprints: VerifiedFingerprintsMap,
): Promise<void> {
  const encrypted = await encryptRecord(
    vaultKey,
    VAULT_KEY_VERIFIED_FINGERPRINTS,
    verifiedFingerprints,
  );
  await writeStoreValue(
    username,
    STORE_VAULT,
    VAULT_KEY_VERIFIED_FINGERPRINTS,
    encrypted,
  );
}

export async function saveReplayCache(
  username: string,
  vaultKey: CryptoKey,
  signatures: readonly string[],
): Promise<void> {
  const trimmed = signatures.slice(-MAX_REPLAY_CACHE_SIGNATURES);
  const encrypted = await encryptRecord(
    vaultKey,
    VAULT_KEY_REPLAY_CACHE,
    trimmed,
  );
  await writeStoreValue(
    username,
    STORE_VAULT,
    VAULT_KEY_REPLAY_CACHE,
    encrypted,
  );
}

export async function saveContacts(
  username: string,
  vaultKey: CryptoKey,
  contacts: readonly StoredContact[],
): Promise<StoredContact[]> {
  const sanitized = sanitizeContacts(contacts);
  const encrypted = await encryptRecord(
    vaultKey,
    VAULT_KEY_CONTACTS,
    sanitized,
  );
  await writeStoreValue(username, STORE_VAULT, VAULT_KEY_CONTACTS, encrypted);
  return sanitized;
}

export async function saveReceivedShares(
  username: string,
  vaultKey: CryptoKey,
  shares: readonly StoredReceivedShare[],
): Promise<StoredReceivedShare[]> {
  const sanitized = sanitizeReceivedShares(shares);
  const encrypted = await encryptRecord(
    vaultKey,
    VAULT_KEY_RECEIVED_SHARES,
    sanitized,
  );
  await writeStoreValue(
    username,
    STORE_VAULT,
    VAULT_KEY_RECEIVED_SHARES,
    encrypted,
  );
  return sanitized;
}

function isValidDuressHashRecord(value: unknown): value is DuressHashRecord {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const c = value as Record<string, unknown>;
  return (
    typeof c.saltB64 === "string" &&
    c.saltB64.length > 0 &&
    typeof c.hashB64 === "string" &&
    c.hashB64.length > 0 &&
    typeof c.iterations === "number" &&
    Number.isInteger(c.iterations) &&
    c.iterations > 0
  );
}

/**
 * Reads the salted PBKDF2 duress hash record from the account's `"meta"` store.
 * Returns `null` if no local DB or duress hash exists.
 */
export async function readDuressHashRecord(
  username: string,
): Promise<DuressHashRecord | null> {
  if (!(await accountDbExists(username))) {
    return null;
  }
  const raw = await readStoreValue<unknown>(
    username,
    STORE_META,
    META_KEY_DURESS_HASH,
  );
  return isValidDuressHashRecord(raw) ? raw : null;
}

/**
 * Saves ONLY the salted PBKDF2-SHA-256 duress hash record into `"meta"`
 * (never the plaintext duress password).
 */
export async function saveDuressHashRecord(
  username: string,
  record: DuressHashRecord,
): Promise<void> {
  await writeStoreValue(username, STORE_META, META_KEY_DURESS_HASH, {
    saltB64: record.saltB64,
    hashB64: record.hashB64,
    iterations: record.iterations,
  } satisfies DuressHashRecord);
}

/**
 * Verifies a user's normal password against this device's local `"vault-ok"`
 * sentinel before allowing sensitive changes like setting a duress password.
 */
export async function verifyVaultPassword(
  username: string,
  password: string,
): Promise<boolean> {
  if (!password) {
    return false;
  }
  if (!(await accountDbExists(username))) {
    return false;
  }
  const inspection = await inspectLocalAccount(username);
  if (!inspection.vaultSalt || !inspection.vaultOk) {
    return false;
  }
  const vaultKey = await deriveVaultKey(password, inspection.vaultSalt);
  const check = await decryptRecord<VaultCheckPayload>(
    vaultKey,
    META_KEY_VAULT_OK,
    inspection.vaultOk,
  );
  return check?.ok === true;
}

export async function deleteRoomHistory(
  username: string,
  roomId: string,
): Promise<void> {
  await deleteStoreValue(username, STORE_VAULT, getHistoryRecordName(roomId));
}
