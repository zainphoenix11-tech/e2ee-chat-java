/**
 * Low-level per-account IndexedDB database wrapper.
 *
 * Security & isolation rules:
 * - Each account gets its own IndexedDB database (`e2ee-chat-account:<username>`)
 *   so two accounts logged into the same browser never mix keys, history, or
 *   trust state.
 * - This module MUST NOT call `crypto.subtle`; all vault encryption happens in
 *   `client/src/crypto/` via `encryptRecord` / `decryptRecord`.
 * - Every IndexedDB operation wraps browser errors (e.g. private browsing
 *   restrictions, quota errors, or blocked deletes) into `StorageError` so the
 *   UI can show a clear message instead of crashing.
 */

export const ACCOUNT_DB_PREFIX = "e2ee-chat-account:";
export const ACCOUNT_DB_VERSION = 1;

export const STORE_META = "meta";
export const STORE_IDENTITY = "identity";
export const STORE_VAULT = "vault";

export type AccountStoreName =
  | typeof STORE_META
  | typeof STORE_IDENTITY
  | typeof STORE_VAULT;

export class StorageError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "StorageError";
  }
}

export function getAccountDbName(username: string): string {
  const canonical = username.trim().toLowerCase();
  if (!canonical) {
    throw new StorageError("Cannot open local storage without a username.");
  }
  return `${ACCOUNT_DB_PREFIX}${canonical}`;
}

function getIndexedDbFactory(): IDBFactory {
  try {
    const idb = globalThis.indexedDB;
    if (!idb) {
      throw new StorageError(
        "Local browser storage (IndexedDB) is unavailable in this environment.",
      );
    }
    return idb;
  } catch (err) {
    if (err instanceof StorageError) {
      throw err;
    }
    throw new StorageError(
      "Local browser storage (IndexedDB) is blocked or unavailable.",
      { cause: err },
    );
  }
}

function describeIdbError(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) {
    return `${fallback} (${err.message})`;
  }
  return fallback;
}

const openHandles = new Map<string, Set<IDBDatabase>>();

function trackHandle(dbName: string, db: IDBDatabase): void {
  let set = openHandles.get(dbName);
  if (!set) {
    set = new Set<IDBDatabase>();
    openHandles.set(dbName, set);
  }
  set.add(db);
}

function untrackAndClose(dbName: string, db: IDBDatabase): void {
  const set = openHandles.get(dbName);
  if (set) {
    set.delete(db);
    if (set.size === 0) {
      openHandles.delete(dbName);
    }
  }
  try {
    db.close();
  } catch {
    // Ignore close errors during cleanup.
  }
}

function openDatabase(dbName: string): Promise<IDBDatabase> {
  const idb = getIndexedDbFactory();
  return new Promise((resolve, reject) => {
    let request: IDBOpenDBRequest;
    try {
      request = idb.open(dbName, ACCOUNT_DB_VERSION);
    } catch (err) {
      reject(
        new StorageError(
          describeIdbError(err, "Unable to open local account storage."),
          { cause: err },
        ),
      );
      return;
    }

    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_META)) {
        db.createObjectStore(STORE_META);
      }
      if (!db.objectStoreNames.contains(STORE_IDENTITY)) {
        db.createObjectStore(STORE_IDENTITY);
      }
      if (!db.objectStoreNames.contains(STORE_VAULT)) {
        db.createObjectStore(STORE_VAULT);
      }
    };

    request.onsuccess = () => {
      const db = request.result;
      trackHandle(dbName, db);
      db.onversionchange = () => {
        untrackAndClose(dbName, db);
      };
      resolve(db);
    };

    request.onerror = () => {
      reject(
        new StorageError(
          describeIdbError(
            request.error,
            "Failed to open local account storage.",
          ),
          { cause: request.error },
        ),
      );
    };

    request.onblocked = () => {
      reject(
        new StorageError(
          "Local account storage is blocked by another open tab or operation.",
        ),
      );
    };
  });
}

async function withStore<T>(
  username: string,
  storeName: AccountStoreName,
  mode: IDBTransactionMode,
  fn: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const dbName = getAccountDbName(username);
  const db = await openDatabase(dbName);
  try {
    return await new Promise<T>((resolve, reject) => {
      let tx: IDBTransaction;
      let req: IDBRequest<T>;
      try {
        tx = db.transaction(storeName, mode);
        req = fn(tx.objectStore(storeName));
      } catch (err) {
        reject(
          new StorageError(
            describeIdbError(
              err,
              `Failed to access local storage store "${storeName}".`,
            ),
            { cause: err },
          ),
        );
        return;
      }

      let result: T;
      let hasResult = false;

      req.onsuccess = () => {
        result = req.result;
        hasResult = true;
      };

      req.onerror = () => {
        reject(
          new StorageError(
            describeIdbError(
              req.error,
              `Local storage operation failed on "${storeName}".`,
            ),
            { cause: req.error },
          ),
        );
      };

      tx.oncomplete = () => {
        resolve(hasResult ? result : (undefined as T));
      };

      tx.onabort = () => {
        reject(
          new StorageError(
            describeIdbError(
              tx.error,
              `Local storage transaction aborted on "${storeName}".`,
            ),
            { cause: tx.error },
          ),
        );
      };

      tx.onerror = () => {
        reject(
          new StorageError(
            describeIdbError(
              tx.error,
              `Local storage transaction error on "${storeName}".`,
            ),
            { cause: tx.error },
          ),
        );
      };
    });
  } finally {
    untrackAndClose(dbName, db);
  }
}

export async function readStoreValue<T>(
  username: string,
  storeName: AccountStoreName,
  key: string,
): Promise<T | undefined> {
  return withStore<T | undefined>(username, storeName, "readonly", (store) =>
    store.get(key),
  );
}

export async function writeStoreValue<T>(
  username: string,
  storeName: AccountStoreName,
  key: string,
  value: T,
): Promise<void> {
  await withStore(username, storeName, "readwrite", (store) =>
    store.put(value, key),
  );
}

export async function deleteStoreValue(
  username: string,
  storeName: AccountStoreName,
  key: string,
): Promise<void> {
  await withStore(username, storeName, "readwrite", (store) =>
    store.delete(key),
  );
}

export async function writeStoreEntries(
  username: string,
  entries: Array<{ storeName: AccountStoreName; key: string; value: unknown }>,
): Promise<void> {
  if (entries.length === 0) {
    return;
  }
  const dbName = getAccountDbName(username);
  const storeNames = Array.from(new Set(entries.map((entry) => entry.storeName)));
  const db = await openDatabase(dbName);
  try {
    await new Promise<void>((resolve, reject) => {
      let tx: IDBTransaction;
      try {
        tx = db.transaction(storeNames, "readwrite");
        for (const entry of entries) {
          tx.objectStore(entry.storeName).put(entry.value, entry.key);
        }
      } catch (err) {
        reject(
          new StorageError(
            describeIdbError(err, "Failed to write local account storage."),
            { cause: err },
          ),
        );
        return;
      }

      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(
          new StorageError(
            describeIdbError(
              tx.error,
              "Local storage transaction aborted while writing.",
            ),
            { cause: tx.error },
          ),
        );
      tx.onerror = () =>
        reject(
          new StorageError(
            describeIdbError(tx.error, "Local storage write failed."),
            { cause: tx.error },
          ),
        );
    });
  } finally {
    untrackAndClose(dbName, db);
  }
}

export async function readAllStoreEntries(
  username: string,
  storeName: AccountStoreName,
): Promise<Array<{ key: string; value: unknown }>> {
  const dbName = getAccountDbName(username);
  const db = await openDatabase(dbName);
  try {
    return await new Promise<Array<{ key: string; value: unknown }>>(
      (resolve, reject) => {
        let tx: IDBTransaction;
        let keysReq: IDBRequest<IDBValidKey[]>;
        let valuesReq: IDBRequest<unknown[]>;
        try {
          tx = db.transaction(storeName, "readonly");
          const store = tx.objectStore(storeName);
          keysReq = store.getAllKeys();
          valuesReq = store.getAll();
        } catch (err) {
          reject(
            new StorageError(
              describeIdbError(
                err,
                `Failed to read local storage store "${storeName}".`,
              ),
              { cause: err },
            ),
          );
          return;
        }

        let keys: IDBValidKey[] = [];
        let values: unknown[] = [];

        keysReq.onsuccess = () => {
          keys = keysReq.result;
        };
        valuesReq.onsuccess = () => {
          values = valuesReq.result;
        };

        tx.oncomplete = () => {
          const out: Array<{ key: string; value: unknown }> = [];
          for (let i = 0; i < keys.length; i += 1) {
            if (typeof keys[i] === "string") {
              out.push({ key: keys[i] as string, value: values[i] });
            }
          }
          resolve(out);
        };
        tx.onabort = () =>
          reject(
            new StorageError(
              describeIdbError(
                tx.error,
                `Local storage read aborted on "${storeName}".`,
              ),
              { cause: tx.error },
            ),
          );
        tx.onerror = () =>
          reject(
            new StorageError(
              describeIdbError(
                tx.error,
                `Local storage read error on "${storeName}".`,
              ),
              { cause: tx.error },
            ),
          );
      },
    );
  } finally {
    untrackAndClose(dbName, db);
  }
}

/**
 * Returns `false` if `indexedDB.databases()` confirms this account has no local
 * database yet (avoiding creating an empty DB on pre-login duress checks).
 */
export async function accountDbExists(username: string): Promise<boolean> {
  const dbName = getAccountDbName(username);
  const idb = getIndexedDbFactory();
  if (typeof idb.databases !== "function") {
    return true;
  }
  try {
    const dbs = await idb.databases();
    return dbs.some((entry) => entry.name === dbName);
  } catch {
    return true;
  }
}

function clearWebStorage(storage: Storage | undefined): void {
  if (!storage) {
    return;
  }
  try {
    if (typeof storage.clear === "function") {
      storage.clear();
      return;
    }
    if (
      typeof storage.length === "number" &&
      typeof storage.key === "function" &&
      typeof storage.removeItem === "function"
    ) {
      const keys: string[] = [];
      for (let i = 0; i < storage.length; i += 1) {
        const key = storage.key(i);
        if (key !== null) {
          keys.push(key);
        }
      }
      for (const key of keys) {
        storage.removeItem(key);
      }
    }
  } catch {
    // Ignore storage errors in restricted environments or mocked tests.
  }
}

/**
 * Clears localStorage and sessionStorage entries for this app origin (called
 * alongside `wipeAccountData` during a duress panic wipe).
 */
export function clearAppBrowserStorage(): void {
  if (typeof globalThis.localStorage !== "undefined") {
    clearWebStorage(globalThis.localStorage);
  }
  if (typeof globalThis.sessionStorage !== "undefined") {
    clearWebStorage(globalThis.sessionStorage);
  }
}

/**
 * Deletes ALL local IndexedDB data for `username` (used by duress wipe
 * and account reset flows). Leaves the server account untouched.
 *
 * Note: deleting the database also removes `"meta"` (including the duress hash
 * itself), so subsequent logins cannot match the duress password again.
 */
export async function wipeAccountData(username: string): Promise<void> {
  const dbName = getAccountDbName(username);
  const existing = openHandles.get(dbName);
  if (existing) {
    for (const handle of Array.from(existing)) {
      untrackAndClose(dbName, handle);
    }
  }

  const idb = getIndexedDbFactory();
  await new Promise<void>((resolve, reject) => {
    let req: IDBOpenDBRequest;
    try {
      req = idb.deleteDatabase(dbName);
    } catch (err) {
      reject(
        new StorageError(
          describeIdbError(err, "Failed to wipe local account storage."),
          { cause: err },
        ),
      );
      return;
    }

    req.onsuccess = () => resolve();
    req.onerror = () =>
      reject(
        new StorageError(
          describeIdbError(req.error, "Failed to wipe local account storage."),
          { cause: req.error },
        ),
      );
    req.onblocked = () =>
      reject(
        new StorageError(
          "Cannot wipe local account storage while another tab is using it.",
        ),
      );
  });
}
