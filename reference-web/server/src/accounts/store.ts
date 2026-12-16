import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Persisted account record stored by the server.
 *
 * Security invariant: the server stores only the salted scrypt hash of the
 * client-derived loginSecret (never the plaintext password or raw loginSecret)
 * plus the user's registered public keys.
 */
export interface AccountRecord {
  username: string; // canonical lowercase username
  passwordHash: string; // Base64 64-byte scrypt derived key
  passwordSalt: string; // Base64 16-byte per-account random salt
  createdAt: number; // Unix epoch milliseconds
  rsaPublicKeySpki: string;
  ecdsaPublicKeySpki: string;
}

/**
 * Thrown when attempting to register a username that already exists
 * (compared case-insensitively).
 */
export class AccountExistsError extends Error {
  constructor(username: string) {
    super(`Account already exists: ${username}`);
    this.name = "AccountExistsError";
  }
}

/**
 * Storage abstraction for user accounts.
 * Keeping an explicit interface lets the server use Node's built-in
 * `node:sqlite` by default and transparently fall back to a JSON file store
 * in environments where `node:sqlite` cannot be imported.
 */
export interface AccountStore {
  createAccount(record: AccountRecord): Promise<void>;
  getAccount(username: string): Promise<AccountRecord | null>;
  replacePublicKeys(
    username: string,
    rsaPublicKeySpki: string,
    ecdsaPublicKeySpki: string,
  ): Promise<boolean>;
  close(): Promise<void>;
}

const DEFAULT_DATA_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../data",
);

export function resolveDataDir(dataDir?: string): string {
  if (dataDir && dataDir.trim().length > 0) {
    return path.resolve(dataDir);
  }
  const envDir = process.env.DATA_DIR?.trim();
  if (envDir && envDir.length > 0) {
    return path.resolve(envDir);
  }
  return DEFAULT_DATA_DIR;
}

type SqliteModule = typeof import("node:sqlite");
type DatabaseSyncInstance = InstanceType<SqliteModule["DatabaseSync"]>;

interface AccountRow {
  username: string;
  password_hash: string;
  password_salt: string;
  created_at: number;
  rsa_public_key_spki: string;
  ecdsa_public_key_spki: string;
}

function isSqlitePrimaryKeyError(err: unknown): boolean {
  if (!(err instanceof Error)) {
    return false;
  }
  const message = err.message.toUpperCase();
  const code = (err as Error & { errcode?: number; code?: string }).code;
  return (
    message.includes("UNIQUE CONSTRAINT") ||
    message.includes("PRIMARY KEY") ||
    code === "ERR_SQLITE_ERROR"
  );
}

/**
 * SQLite account repository powered by Node's built-in `node:sqlite`.
 * Native SQLite add-ons are avoided because they fail to build on some
 * student/Windows environments.
 */
export class SqliteAccountStore implements AccountStore {
  private readonly db: DatabaseSyncInstance;

  constructor(
    dbPath: string,
    DatabaseSyncCtor: SqliteModule["DatabaseSync"],
  ) {
    this.db = new DatabaseSyncCtor(dbPath);
    // WAL improves concurrent read/write responsiveness for file-backed DBs.
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS accounts (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        password_salt TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        rsa_public_key_spki TEXT NOT NULL,
        ecdsa_public_key_spki TEXT NOT NULL
      );
    `);
  }

  async createAccount(record: AccountRecord): Promise<void> {
    const canonical = record.username.toLowerCase();
    const stmt = this.db.prepare(`
      INSERT INTO accounts (
        username,
        password_hash,
        password_salt,
        created_at,
        rsa_public_key_spki,
        ecdsa_public_key_spki
      ) VALUES (?, ?, ?, ?, ?, ?)
    `);

    try {
      stmt.run(
        canonical,
        record.passwordHash,
        record.passwordSalt,
        record.createdAt,
        record.rsaPublicKeySpki,
        record.ecdsaPublicKeySpki,
      );
    } catch (err) {
      if (isSqlitePrimaryKeyError(err)) {
        throw new AccountExistsError(canonical);
      }
      throw err;
    }
  }

  async getAccount(username: string): Promise<AccountRecord | null> {
    const canonical = username.toLowerCase();
    const stmt = this.db.prepare(`
      SELECT
        username,
        password_hash,
        password_salt,
        created_at,
        rsa_public_key_spki,
        ecdsa_public_key_spki
      FROM accounts
      WHERE username = ?
    `);
    const row = stmt.get(canonical) as AccountRow | undefined;
    if (!row) {
      return null;
    }
    return {
      username: row.username,
      passwordHash: row.password_hash,
      passwordSalt: row.password_salt,
      createdAt: row.created_at,
      rsaPublicKeySpki: row.rsa_public_key_spki,
      ecdsaPublicKeySpki: row.ecdsa_public_key_spki,
    };
  }

  async replacePublicKeys(
    username: string,
    rsaPublicKeySpki: string,
    ecdsaPublicKeySpki: string,
  ): Promise<boolean> {
    const canonical = username.toLowerCase();
    const stmt = this.db.prepare(`
      UPDATE accounts
      SET rsa_public_key_spki = ?, ecdsa_public_key_spki = ?
      WHERE username = ?
    `);
    const result = stmt.run(rsaPublicKeySpki, ecdsaPublicKeySpki, canonical);
    return Number(result.changes) > 0;
  }

  async close(): Promise<void> {
    this.db.close();
  }
}

/**
 * Fallback JSON-file account store used when `node:sqlite` cannot be imported.
 * Stores records keyed by canonical lowercase username and writes via a temp
 * file + rename so an interrupted write cannot leave a truncated JSON file.
 */
export class JsonFileAccountStore implements AccountStore {
  private readonly filePath: string | null;
  private readonly accounts = new Map<string, AccountRecord>();

  constructor(filePath: string) {
    this.filePath = filePath === ":memory:" ? null : filePath;
    if (this.filePath && fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, "utf8");
      if (raw.trim().length > 0) {
        const parsed = JSON.parse(raw) as Record<string, AccountRecord>;
        for (const [key, record] of Object.entries(parsed)) {
          this.accounts.set(key.toLowerCase(), {
            ...record,
            username: record.username.toLowerCase(),
          });
        }
      }
    }
  }

  private flush(): void {
    if (!this.filePath) {
      return;
    }
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const serialized = JSON.stringify(Object.fromEntries(this.accounts), null, 2);
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, serialized, "utf8");
    fs.renameSync(tmpPath, this.filePath);
  }

  async createAccount(record: AccountRecord): Promise<void> {
    const canonical = record.username.toLowerCase();
    if (this.accounts.has(canonical)) {
      throw new AccountExistsError(canonical);
    }
    this.accounts.set(canonical, {
      ...record,
      username: canonical,
    });
    this.flush();
  }

  async getAccount(username: string): Promise<AccountRecord | null> {
    const record = this.accounts.get(username.toLowerCase());
    return record ? { ...record } : null;
  }

  async replacePublicKeys(
    username: string,
    rsaPublicKeySpki: string,
    ecdsaPublicKeySpki: string,
  ): Promise<boolean> {
    const canonical = username.toLowerCase();
    const existing = this.accounts.get(canonical);
    if (!existing) {
      return false;
    }
    this.accounts.set(canonical, {
      ...existing,
      rsaPublicKeySpki,
      ecdsaPublicKeySpki,
    });
    this.flush();
    return true;
  }

  async close(): Promise<void> {
    // Nothing to release for the JSON file store.
  }
}

export interface CreateAccountStoreOptions {
  dataDir?: string;
  inMemory?: boolean;
  importSqlite?: () => Promise<SqliteModule>;
}

/**
 * Opens an `AccountStore`, preferring `node:sqlite` and automatically falling
 * back to `JsonFileAccountStore` if `node:sqlite` cannot be imported.
 */
export async function createAccountStore(
  options: CreateAccountStoreOptions = {},
): Promise<AccountStore> {
  const inMemory = options.inMemory ?? false;
  const dir = inMemory ? null : resolveDataDir(options.dataDir);
  if (dir) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const loader = options.importSqlite ?? (() => import("node:sqlite"));
  try {
    const sqlite = await loader();
    const dbPath = dir ? path.join(dir, "accounts.db") : ":memory:";
    return new SqliteAccountStore(dbPath, sqlite.DatabaseSync);
  } catch {
    const jsonPath = dir ? path.join(dir, "accounts.json") : ":memory:";
    return new JsonFileAccountStore(jsonPath);
  }
}
