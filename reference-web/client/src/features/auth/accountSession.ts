import {
  createDuressHashRecord,
  createVaultSalt,
  deriveLoginSecret,
  deriveVaultKey,
  exportRsaPublicKeySpki,
  exportSigningPublicKeySpki,
  generateRsaKeyPair,
  generateSigningKeyPair,
  MIN_DURESS_PASSWORD_LENGTH,
  verifyDuressPassword,
} from "../../crypto/index.ts";
import {
  createDecoySessionData,
  type DecoySessionData,
} from "../../state/decoyData.ts";
import { PeerRegistry } from "../../state/peerRegistry.ts";
import { SessionStore } from "../../state/sessionStore.ts";
import {
  appendRoomMessage,
  clearAppBrowserStorage,
  deleteRoomHistory,
  initializeAccountStorage,
  inspectLocalAccount,
  MAX_CONTACTS,
  readDuressHashRecord,
  saveContacts,
  saveDuressHashRecord,
  savePinnedPeers,
  saveReceivedShares,
  saveReplayCache,
  saveVerifiedFingerprints,
  StorageError,
  type PinnedPeersMap,
  type StoredChatMessage,
  type StoredContact,
  type StoredIdentity,
  type StoredReceivedShare,
  type UnlockedVaultData,
  type VerifiedFingerprintsMap,
  unlockAccountVault,
  verifyVaultPassword,
  wipeAccountData,
} from "../../storage/index.ts";
import {
  ApiError,
  fetchUserKeys,
  getDefaultApiUrl,
  loginAccount,
  logoutAccount,
  registerAccount,
  replaceAccountKeys,
  type FetchLike,
} from "./apiClient.ts";

export { MAX_CONTACTS };
export const USERNAME_RE = /^[A-Za-z0-9_]{3,32}$/;
export const CANONICAL_USERNAME_RE = /^[a-z0-9_]{3,32}$/;
export const MIN_PASSWORD_LENGTH = 10;
export const MAX_ROOM_ID_LENGTH = 64;
export const MAX_MESSAGE_LENGTH = 4000;

/**
 * Exposed derivation hooks so unit tests can spy on both PBKDF2 paths without
 * ESM live-binding limitations.
 */
export const loginCryptoDeps = {
  deriveLoginSecret,
  verifyDuressPassword,
};

export interface PasswordStrength {
  label: "Too short" | "Weak" | "Fair" | "Good" | "Strong";
  hint: string;
  valid: boolean;
}

export function canonicalizeUsername(raw: string): string {
  return raw.trim().toLowerCase();
}

export function isValidAccountUsername(raw: string): boolean {
  return USERNAME_RE.test(raw.trim());
}

/**
 * Computes the deterministic 1:1 direct-chat roomId (`dm:<a>:<b>`) using
 * lowercase usernames sorted alphabetically so both peers agree on the room.
 */
export function getDmRoomId(userA: string, userB: string): string {
  const a = canonicalizeUsername(userA);
  const b = canonicalizeUsername(userB);
  const [first, second] = a < b ? [a, b] : [b, a];
  return `dm:${first}:${second}`;
}

export function parseDmRoomId(roomId: string): [string, string] | null {
  if (!roomId.startsWith("dm:")) {
    return null;
  }
  const parts = roomId.split(":");
  if (parts.length !== 3) {
    return null;
  }
  const [, userA, userB] = parts;
  if (
    !CANONICAL_USERNAME_RE.test(userA) ||
    !CANONICAL_USERNAME_RE.test(userB) ||
    userA >= userB
  ) {
    return null;
  }
  return [userA, userB];
}

export function getDmPeerFromRoomId(
  roomId: string,
  myUsername: string,
): string | null {
  const participants = parseDmRoomId(roomId);
  if (!participants) {
    return null;
  }
  const me = canonicalizeUsername(myUsername);
  if (participants[0] === me) {
    return participants[1];
  }
  if (participants[1] === me) {
    return participants[0];
  }
  return null;
}

export function validateGroupRoomId(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "Room name is required.";
  }
  if (trimmed.length > MAX_ROOM_ID_LENGTH) {
    return `Room name must be ${MAX_ROOM_ID_LENGTH} characters or fewer.`;
  }
  if (trimmed.startsWith("dm:")) {
    return 'Group room names cannot start with "dm:".';
  }
  return null;
}

export function evaluatePasswordStrength(password: string): PasswordStrength {
  if (password.length < MIN_PASSWORD_LENGTH) {
    return {
      label: "Too short",
      hint: `Minimum ${MIN_PASSWORD_LENGTH} characters (${password.length}/${MIN_PASSWORD_LENGTH}).`,
      valid: false,
    };
  }

  let classes = 0;
  if (/[a-z]/.test(password)) classes += 1;
  if (/[A-Z]/.test(password)) classes += 1;
  if (/[0-9]/.test(password)) classes += 1;
  if (/[^A-Za-z0-9]/.test(password)) classes += 1;

  if (password.length >= 16 && classes >= 3) {
    return {
      label: "Strong",
      hint: "Strong passphrase.",
      valid: true,
    };
  }
  if (password.length >= 12 && classes >= 3) {
    return {
      label: "Good",
      hint: "Good password strength.",
      valid: true,
    };
  }
  if (classes >= 2 || password.length >= 14) {
    return {
      label: "Fair",
      hint: "Fair. Adding uppercase letters, numbers, or symbols strengthens your local vault.",
      valid: true,
    };
  }
  return {
    label: "Weak",
    hint: "Weak. Mix letters, numbers, and symbols or use a longer passphrase.",
    valid: true,
  };
}

async function generateDeviceIdentity(): Promise<StoredIdentity> {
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

function formatAuthError(err: unknown, context: "register" | "login" | "keys"): string {
  if (err instanceof StorageError) {
    return err.message;
  }
  if (err instanceof ApiError) {
    if (err.status === 429) {
      return context === "register"
        ? "Too many registration attempts from this IP. Please try again later."
        : "Too many failed login attempts. Please wait 5 minutes before trying again.";
    }
    if (context === "login" && (err.status === 401 || err.status === 400)) {
      return "invalid username or password";
    }
    if (context === "register" && err.status === 409) {
      return "That username is already taken.";
    }
    return err.message;
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return "Unexpected authentication error.";
}

export interface PendingNewDeviceDecision {
  kind: "new-device";
  username: string;
  token: string;
  expiresAt: number;
  loginSecret: string;
  vaultSalt: Uint8Array;
  vaultKey: CryptoKey;
}

export interface PendingKeysReplacedDecision {
  kind: "keys-replaced";
  username: string;
  token: string;
  expiresAt: number;
  loginSecret: string;
  vaultKey: CryptoKey;
  unlockedVault: UnlockedVaultData;
}

export type PendingKeyDecision =
  | PendingNewDeviceDecision
  | PendingKeysReplacedDecision;

export type LoginFlowResult =
  | { status: "authenticated"; session: AccountSession }
  | { status: "needs-decision"; decision: PendingKeyDecision }
  | { status: "decoy"; decoy: DecoySessionData };

export interface AuthContextOptions {
  apiBaseUrl?: string;
  fetchFn?: FetchLike;
}

/**
 * Unlocked in-memory account session.
 * Holds the session token, unlocked AES-GCM vault key, non-extractable device
 * identity keys, and decrypted local state. `clearMemory()` drops everything
 * from memory on logout while leaving encrypted IndexedDB data intact.
 */
export class AccountSession {
  readonly username: string;
  private token: string | null;
  readonly expiresAt: number;
  private identity: StoredIdentity | null;
  private vaultKey: CryptoKey | null;
  private roomHistories: Record<string, StoredChatMessage[]>;
  private pinnedPeers: PinnedPeersMap;
  private verifiedFingerprints: VerifiedFingerprintsMap;
  private replayCache: string[];
  private contacts: StoredContact[];
  private receivedShares: StoredReceivedShare[];
  private peerRegistry: PeerRegistry | null = null;
  private peerRegistryPromise: Promise<PeerRegistry> | null = null;
  private writeQueue: Promise<void> = Promise.resolve();
  private readonly apiBaseUrl: string;
  private readonly fetchFn: FetchLike;
  private onStorageError?: (message: string) => void;

  constructor(params: {
    username: string;
    token: string;
    expiresAt: number;
    vaultKey: CryptoKey;
    unlockedVault: UnlockedVaultData;
    apiBaseUrl: string;
    fetchFn: FetchLike;
  }) {
    this.username = params.username;
    this.token = params.token;
    this.expiresAt = params.expiresAt;
    this.identity = params.unlockedVault.identity;
    this.vaultKey = params.vaultKey;
    this.roomHistories = { ...params.unlockedVault.roomHistories };
    this.pinnedPeers = { ...params.unlockedVault.pinnedPeers };
    this.verifiedFingerprints = { ...params.unlockedVault.verifiedFingerprints };
    this.replayCache = [...params.unlockedVault.replayCache];
    this.contacts = params.unlockedVault.contacts.map((c) => ({
      username: c.username,
      directoryKeys: { ...c.directoryKeys },
      addedAt: c.addedAt,
    }));
    this.receivedShares = params.unlockedVault.receivedShares.map((s) => ({
      ...s,
    }));
    this.apiBaseUrl = params.apiBaseUrl;
    this.fetchFn = params.fetchFn;
  }

  setStorageErrorHandler(handler: ((message: string) => void) | undefined): void {
    this.onStorageError = handler;
  }

  getToken(): string | null {
    return this.token;
  }

  getKnownRoomIds(): string[] {
    return Object.keys(this.roomHistories).sort();
  }

  getKnownGroupRoomIds(): string[] {
    return Object.keys(this.roomHistories)
      .filter((roomId) => !roomId.startsWith("dm:"))
      .sort();
  }

  getContacts(): StoredContact[] {
    return this.contacts.map((c) => ({
      username: c.username,
      directoryKeys: { ...c.directoryKeys },
      addedAt: c.addedAt,
    }));
  }

  getReceivedShares(): StoredReceivedShare[] {
    return this.receivedShares.map((s) => ({ ...s }));
  }

  async addReceivedShare(share: StoredReceivedShare): Promise<void> {
    if (!this.vaultKey) {
      return;
    }
    const dedupeKey = `${share.vaultId}:${share.shareIndex}:${share.from}`;
    if (
      this.receivedShares.some(
        (existing) =>
          `${existing.vaultId}:${existing.shareIndex}:${existing.from}` ===
          dedupeKey,
      )
    ) {
      return;
    }

    const next = [...this.receivedShares, { ...share }];
    this.receivedShares = next;

    await this.enqueueVaultWrite(async (key) => {
      const saved = await saveReceivedShares(this.username, key, next);
      if (this.vaultKey === key) {
        this.receivedShares = saved;
      }
    });
  }

  /**
   * Configures or replaces this account's local duress password.
   *
   * Security rules:
   * - Requires verifying the user's normal password against the local vault first.
   * - Duress password must be at least 10 characters and must differ from the
   *   normal password.
   * - Stores ONLY a salted PBKDF2-SHA-256 hash (310,000 iterations, random
   *   16-byte salt) in the account's `"meta"` store.
   */
  async setDuressPassword(
    currentPassword: string,
    duressPassword: string,
    duressPasswordConfirm: string,
  ): Promise<void> {
    if (!this.vaultKey) {
      throw new Error("Account session is locked.");
    }
    if (!currentPassword) {
      throw new Error("Please enter your current normal password first.");
    }
    if (duressPassword.length < MIN_DURESS_PASSWORD_LENGTH) {
      throw new Error(
        `Duress password must be at least ${MIN_DURESS_PASSWORD_LENGTH} characters.`,
      );
    }
    if (duressPassword === currentPassword) {
      throw new Error(
        "Duress password must differ from your normal password.",
      );
    }
    if (duressPassword !== duressPasswordConfirm) {
      throw new Error("Duress passwords do not match.");
    }

    const validNormal = await verifyVaultPassword(this.username, currentPassword);
    if (!validNormal) {
      throw new Error("Current normal password is incorrect.");
    }

    const record = await createDuressHashRecord(duressPassword);
    await saveDuressHashRecord(this.username, record);
  }

  getRoomHistory(roomId: string): StoredChatMessage[] {
    return [...(this.roomHistories[roomId] ?? [])];
  }

  getPinnedPeersSnapshot(): PinnedPeersMap {
    return { ...this.pinnedPeers };
  }

  getVerifiedFingerprintsSnapshot(): VerifiedFingerprintsMap {
    return { ...this.verifiedFingerprints };
  }

  private enqueueVaultWrite(task: (vaultKey: CryptoKey) => Promise<void>): Promise<void> {
    const activeKey = this.vaultKey;
    if (!activeKey) {
      return Promise.resolve();
    }
    this.writeQueue = this.writeQueue
      .then(async () => {
        if (this.vaultKey !== activeKey || !this.vaultKey) {
          return;
        }
        await task(this.vaultKey);
      })
      .catch((err) => {
        if (err instanceof StorageError) {
          this.onStorageError?.(err.message);
        } else {
          this.onStorageError?.("Failed to persist encrypted local data.");
        }
      });
    return this.writeQueue;
  }

  async getPeerRegistry(): Promise<PeerRegistry> {
    if (this.peerRegistry) {
      return this.peerRegistry;
    }
    if (this.peerRegistryPromise) {
      return this.peerRegistryPromise;
    }
    if (!this.identity || !this.vaultKey) {
      throw new Error("Account session is locked.");
    }

    const identity = this.identity;
    this.peerRegistryPromise = PeerRegistry.fromIdentity({
      userId: this.username,
      identity,
      pinnedPeers: this.pinnedPeers,
      verifiedFingerprints: this.verifiedFingerprints,
      replayCache: this.replayCache,
      contacts: this.contacts,
      callbacks: {
        onPinnedPeersChange: (peers) => {
          this.pinnedPeers = { ...peers };
          void this.enqueueVaultWrite((key) =>
            savePinnedPeers(this.username, key, this.pinnedPeers),
          );
        },
        onVerifiedFingerprintsChange: (verified) => {
          this.verifiedFingerprints = { ...verified };
          void this.enqueueVaultWrite((key) =>
            saveVerifiedFingerprints(
              this.username,
              key,
              this.verifiedFingerprints,
            ),
          );
        },
        onReplayCacheChange: (signatures) => {
          this.replayCache = [...signatures];
          void this.enqueueVaultWrite((key) =>
            saveReplayCache(this.username, key, this.replayCache),
          );
        },
      },
    }).then((registry) => {
      this.peerRegistry = registry;
      return registry;
    });

    return this.peerRegistryPromise;
  }

  async createRoomSessionStore(roomId: string): Promise<SessionStore> {
    if (!this.identity || !this.vaultKey) {
      throw new Error("Account session is locked.");
    }
    const peerRegistry = await this.getPeerRegistry();
    return SessionStore.fromIdentity({
      roomId,
      userId: this.username,
      identity: this.identity,
      peerRegistry,
    });
  }

  async addContact(usernameInput: string): Promise<StoredContact> {
    if (!this.token || !this.vaultKey) {
      throw new Error("Account session is locked.");
    }
    const trimmed = usernameInput.trim();
    if (!isValidAccountUsername(trimmed)) {
      throw new Error(
        "Contact username must be 3-32 characters using letters, digits, or underscores.",
      );
    }
    const canonical = canonicalizeUsername(trimmed);
    if (canonical === this.username) {
      throw new Error("You cannot add yourself as a contact.");
    }
    if (this.contacts.some((c) => c.username === canonical)) {
      throw new Error(`${canonical} is already in your contacts.`);
    }
    if (this.contacts.length >= MAX_CONTACTS) {
      throw new Error(`You can have at most ${MAX_CONTACTS} contacts.`);
    }

    let userKeys;
    try {
      userKeys = await fetchUserKeys(
        this.apiBaseUrl,
        this.token,
        canonical,
        this.fetchFn,
      );
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        throw new Error("No such user");
      }
      throw new Error(
        err instanceof Error ? err.message : "Failed to look up user keys.",
      );
    }

    const contact: StoredContact = {
      username: canonicalizeUsername(userKeys.username),
      directoryKeys: {
        rsaSpkiB64: userKeys.rsaPublicKeySpki,
        ecdsaSpkiB64: userKeys.ecdsaPublicKeySpki,
      },
      addedAt: Date.now(),
    };

    const nextContacts = [...this.contacts, contact];
    this.contacts = nextContacts;
    this.peerRegistry?.setContactDirectoryKeys(
      contact.username,
      contact.directoryKeys,
    );

    await this.enqueueVaultWrite(async (key) => {
      const saved = await saveContacts(this.username, key, nextContacts);
      if (this.vaultKey === key) {
        this.contacts = saved;
      }
    });

    return {
      username: contact.username,
      directoryKeys: { ...contact.directoryKeys },
      addedAt: contact.addedAt,
    };
  }

  async removeContact(usernameInput: string): Promise<string> {
    if (!this.vaultKey) {
      throw new Error("Account session is locked.");
    }
    const canonical = canonicalizeUsername(usernameInput);
    const dmRoomId = getDmRoomId(this.username, canonical);
    const nextContacts = this.contacts.filter((c) => c.username !== canonical);
    this.contacts = nextContacts;
    delete this.roomHistories[dmRoomId];
    this.peerRegistry?.removeContactDirectoryKeys(canonical);

    await this.enqueueVaultWrite(async (key) => {
      const saved = await saveContacts(this.username, key, nextContacts);
      if (this.vaultKey === key) {
        this.contacts = saved;
      }
      await deleteRoomHistory(this.username, dmRoomId);
    });

    return dmRoomId;
  }

  async appendMessage(
    roomId: string,
    message: StoredChatMessage,
  ): Promise<void> {
    // Guard: never persist self-destructing messages (`expiresAt`).
    if (message.expiresAt !== undefined && message.expiresAt !== null) {
      return;
    }
    const current = this.roomHistories[roomId] ?? [];
    const next = [...current, { ...message }].slice(-1000);
    this.roomHistories[roomId] = next;

    await this.enqueueVaultWrite(async (key) => {
      const persisted = await appendRoomMessage(
        this.username,
        key,
        roomId,
        message,
        current,
      );
      if (this.vaultKey === key) {
        this.roomHistories[roomId] = persisted;
      }
    });
  }

  async flushPendingWrites(): Promise<void> {
    await this.writeQueue;
  }

  /**
   * Logs out on the server (best-effort) and wipes all keys, token, and
   * decrypted data from memory while leaving encrypted IndexedDB data intact.
   */
  async logout(): Promise<void> {
    const token = this.token;
    await this.writeQueue;
    this.clearMemory();
    if (token) {
      await logoutAccount(this.apiBaseUrl, token, this.fetchFn);
    }
  }

  clearMemory(): void {
    this.token = null;
    this.vaultKey = null;
    this.identity = null;
    this.roomHistories = {};
    this.pinnedPeers = {};
    this.verifiedFingerprints = {};
    this.replayCache = [];
    this.contacts = [];
    this.receivedShares = [];
    this.peerRegistry = null;
    this.peerRegistryPromise = null;
    this.onStorageError = undefined;
  }
}

/**
 * Registers a new account:
 * - Derives the blind `loginSecret` and generates non-extractable RSA & ECDSA keys.
 * - POSTs `/api/register`. If the server rejects (e.g. 409), stores NOTHING locally.
 * - On 201, initializes per-account IndexedDB (`meta`, `identity`) and logs in.
 */
export async function registerAndUnlockAccount(
  usernameInput: string,
  password: string,
  passwordConfirm: string,
  options: AuthContextOptions = {},
): Promise<AccountSession> {
  const trimmed = usernameInput.trim();
  if (!isValidAccountUsername(trimmed)) {
    throw new Error(
      "Username must be 3-32 characters using letters, digits, or underscores.",
    );
  }
  if (password.length < MIN_PASSWORD_LENGTH) {
    throw new Error(
      `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`,
    );
  }
  if (password !== passwordConfirm) {
    throw new Error("Passwords do not match.");
  }

  const canonical = canonicalizeUsername(trimmed);
  const apiBaseUrl = options.apiBaseUrl ?? getDefaultApiUrl();
  const fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);

  const [identity, loginSecret] = await Promise.all([
    generateDeviceIdentity(),
    deriveLoginSecret(password, canonical),
  ]);

  try {
    await registerAccount(
      apiBaseUrl,
      {
        username: canonical,
        loginSecret,
        rsaPublicKeySpki: identity.rsaSpkiB64,
        ecdsaPublicKeySpki: identity.ecdsaSpkiB64,
      },
      fetchFn,
    );
  } catch (err) {
    // Server rejected registration: do NOT write anything to IndexedDB.
    throw new Error(formatAuthError(err, "register"));
  }

  const vaultSalt = createVaultSalt();
  const vaultKey = await deriveVaultKey(password, vaultSalt);
  await initializeAccountStorage(canonical, vaultKey, vaultSalt, identity);

  let loginRes;
  try {
    loginRes = await loginAccount(
      apiBaseUrl,
      { username: canonical, loginSecret },
      fetchFn,
    );
  } catch (err) {
    throw new Error(formatAuthError(err, "login"));
  }

  return new AccountSession({
    username: canonical,
    token: loginRes.token,
    expiresAt: loginRes.expiresAt,
    vaultKey,
    unlockedVault: {
      identity,
      roomHistories: {},
      pinnedPeers: {},
      verifiedFingerprints: {},
      replayCache: [],
      contacts: [],
      receivedShares: [],
    },
    apiBaseUrl,
    fetchFn,
  });
}

/**
 * Logs into an existing account and inspects per-account IndexedDB:
 * - Always derives BOTH the server login secret AND the local duress check
 *   (PBKDF2-SHA-256, 310,000 iterations) so both paths take comparable time.
 * - If the duress password matches: does NOT contact the server, deletes this
 *   account's local IndexedDB data (`wipeAccountData`), clears app browser
 *   storage, and returns `{ status: "decoy", decoy }` for decoy mode.
 *   Note: after `wipeAccountData`, the local duress hash in `"meta"` is gone as
 *   well, so a subsequent login with that password goes to the server and fails
 *   with the normal generic error.
 * - Case (a): local keys exist & match server SPKIs -> unlock vault & continue.
 * - Case (b): no local keys -> return `needs-decision` (`new-device`) without replacing keys.
 * - Case (c): local keys exist & differ from server -> return `needs-decision` (`keys-replaced`).
 */
export async function loginAndInspectAccount(
  usernameInput: string,
  password: string,
  options: AuthContextOptions = {},
): Promise<LoginFlowResult> {
  const trimmed = usernameInput.trim();
  if (!isValidAccountUsername(trimmed) || password.length === 0) {
    throw new Error("invalid username or password");
  }

  const canonical = canonicalizeUsername(trimmed);
  const apiBaseUrl = options.apiBaseUrl ?? getDefaultApiUrl();
  const fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);

  const duressRecord = await readDuressHashRecord(canonical).catch(() => null);

  // Always execute both PBKDF2 derivations (login secret AND duress check)
  // before making any network request or returning an error.
  const [loginSecret, isDuress] = await Promise.all([
    loginCryptoDeps.deriveLoginSecret(password, canonical),
    loginCryptoDeps.verifyDuressPassword(password, duressRecord),
  ]);

  if (isDuress) {
    // Wipe all local IndexedDB data (keys, vault, history, meta—including the
    // duress hash itself) and app browser storage without contacting the server.
    await wipeAccountData(canonical);
    clearAppBrowserStorage();
    return {
      status: "decoy",
      decoy: createDecoySessionData(canonical),
    };
  }

  let loginRes;
  try {
    loginRes = await loginAccount(
      apiBaseUrl,
      { username: canonical, loginSecret },
      fetchFn,
    );
  } catch (err) {
    throw new Error(formatAuthError(err, "login"));
  }

  let inspection;
  try {
    inspection = await inspectLocalAccount(canonical);
  } catch (err) {
    await logoutAccount(apiBaseUrl, loginRes.token, fetchFn);
    throw new Error(formatAuthError(err, "login"));
  }

  // Case (b): new device (no local identity keys on this device).
  if (!inspection.identity) {
    const vaultSalt = createVaultSalt();
    const vaultKey = await deriveVaultKey(password, vaultSalt);
    return {
      status: "needs-decision",
      decision: {
        kind: "new-device",
        username: canonical,
        token: loginRes.token,
        expiresAt: loginRes.expiresAt,
        loginSecret,
        vaultSalt,
        vaultKey,
      },
    };
  }

  // Local keys exist -> verify local vault password using stored salt & vault-ok.
  if (!inspection.vaultSalt || !inspection.vaultOk) {
    await logoutAccount(apiBaseUrl, loginRes.token, fetchFn);
    throw new Error(
      "Local vault metadata is missing or corrupted on this device.",
    );
  }

  const vaultKey = await deriveVaultKey(password, inspection.vaultSalt);
  let unlockedVault: UnlockedVaultData | null;
  try {
    unlockedVault = await unlockAccountVault(canonical, vaultKey);
  } catch (err) {
    await logoutAccount(apiBaseUrl, loginRes.token, fetchFn);
    throw new Error(formatAuthError(err, "login"));
  }

  if (!unlockedVault) {
    await logoutAccount(apiBaseUrl, loginRes.token, fetchFn);
    throw new Error(
      "Wrong password for the local vault on this device. Staying logged out.",
    );
  }

  // Case (a): local keys match server's registered keys.
  if (
    inspection.identity.rsaSpkiB64 === loginRes.rsaPublicKeySpki &&
    inspection.identity.ecdsaSpkiB64 === loginRes.ecdsaPublicKeySpki
  ) {
    return {
      status: "authenticated",
      session: new AccountSession({
        username: canonical,
        token: loginRes.token,
        expiresAt: loginRes.expiresAt,
        vaultKey,
        unlockedVault,
        apiBaseUrl,
        fetchFn,
      }),
    };
  }

  // Case (c): local keys exist, but server keys were replaced from another device.
  return {
    status: "needs-decision",
    decision: {
      kind: "keys-replaced",
      username: canonical,
      token: loginRes.token,
      expiresAt: loginRes.expiresAt,
      loginSecret,
      vaultKey,
      unlockedVault,
    },
  };
}

/**
 * Confirms Case (b): generates new device keys, registers them on the server
 * via `POST /api/keys`, stores them + vault metadata in IndexedDB, and unlocks.
 */
export async function confirmNewDeviceKeys(
  decision: PendingNewDeviceDecision,
  options: AuthContextOptions = {},
): Promise<AccountSession> {
  const apiBaseUrl = options.apiBaseUrl ?? getDefaultApiUrl();
  const fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);

  const identity = await generateDeviceIdentity();

  try {
    await replaceAccountKeys(
      apiBaseUrl,
      decision.token,
      {
        loginSecret: decision.loginSecret,
        rsaPublicKeySpki: identity.rsaSpkiB64,
        ecdsaPublicKeySpki: identity.ecdsaSpkiB64,
      },
      fetchFn,
    );
  } catch (err) {
    throw new Error(formatAuthError(err, "keys"));
  }

  await initializeAccountStorage(
    decision.username,
    decision.vaultKey,
    decision.vaultSalt,
    identity,
  );

  return new AccountSession({
    username: decision.username,
    token: decision.token,
    expiresAt: decision.expiresAt,
    vaultKey: decision.vaultKey,
    unlockedVault: {
      identity,
      roomHistories: {},
      pinnedPeers: {},
      verifiedFingerprints: {},
      replayCache: [],
      contacts: [],
      receivedShares: [],
    },
    apiBaseUrl,
    fetchFn,
  });
}

/**
 * Confirms Case (c): uploads this device's existing SPKIs back to the server
 * via `POST /api/keys` and completes login with the unlocked local vault.
 */
export async function replaceServerKeysWithLocal(
  decision: PendingKeysReplacedDecision,
  options: AuthContextOptions = {},
): Promise<AccountSession> {
  const apiBaseUrl = options.apiBaseUrl ?? getDefaultApiUrl();
  const fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);

  try {
    await replaceAccountKeys(
      apiBaseUrl,
      decision.token,
      {
        loginSecret: decision.loginSecret,
        rsaPublicKeySpki: decision.unlockedVault.identity.rsaSpkiB64,
        ecdsaPublicKeySpki: decision.unlockedVault.identity.ecdsaSpkiB64,
      },
      fetchFn,
    );
  } catch (err) {
    throw new Error(formatAuthError(err, "keys"));
  }

  return new AccountSession({
    username: decision.username,
    token: decision.token,
    expiresAt: decision.expiresAt,
    vaultKey: decision.vaultKey,
    unlockedVault: decision.unlockedVault,
    apiBaseUrl,
    fetchFn,
  });
}

/** Cancels a pending key decision and logs out on the server. */
export async function cancelPendingKeyDecision(
  decision: PendingKeyDecision,
  options: AuthContextOptions = {},
): Promise<void> {
  const apiBaseUrl = options.apiBaseUrl ?? getDefaultApiUrl();
  const fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);
  await logoutAccount(apiBaseUrl, decision.token, fetchFn);
}
