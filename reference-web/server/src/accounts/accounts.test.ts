import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import WebSocket from "ws";
import { startServer, type RelayServer } from "../index.js";
import { verifyLoginSecret } from "./password.js";
import { LOGIN_LOCK_MS, MAX_LOGIN_FAILURES } from "./rateLimit.js";
import { SESSION_TTL_MS, SessionStore } from "./sessions.js";
import { createAccountStore, JsonFileAccountStore } from "./store.js";

const RSA_KEY_1 = Buffer.from("rsa-public-key-spki-v1-sample-data").toString("base64");
const ECDSA_KEY_1 = Buffer.from("ecdsa-public-key-spki-v1-sample-data").toString("base64");
const RSA_KEY_2 = Buffer.from("rsa-public-key-spki-v2-rotated-data").toString("base64");
const ECDSA_KEY_2 = Buffer.from("ecdsa-public-key-spki-v2-rotated-data").toString("base64");

function makeLoginSecret(seed: string): string {
  return crypto.createHash("sha256").update(seed, "utf8").digest("base64");
}

describe("accounts storage, HTTP API, sessions, and rate limiting", () => {
  let relay: RelayServer | undefined;
  const tempDirs: string[] = [];

  function makeTempDir(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "e2ee-chat-test-"));
    tempDirs.push(dir);
    return dir;
  }

  async function setup(options: {
    now?: () => number;
    dataDir?: string;
    allowedOrigin?: string;
  } = {}): Promise<{ baseUrl: string; port: number; server: RelayServer }> {
    relay = await startServer(0, {
      inMemoryStore: !options.dataDir,
      dataDir: options.dataDir,
      now: options.now,
      allowedOrigin: options.allowedOrigin,
    });
    const address = relay.server.address();
    if (!address || typeof address === "string") {
      throw new Error("Expected ephemeral TCP port");
    }
    return {
      baseUrl: `http://127.0.0.1:${address.port}`,
      port: address.port,
      server: relay,
    };
  }

  afterEach(async () => {
    vi.restoreAllMocks();
    if (relay) {
      await new Promise<void>((resolve) => {
        relay?.wss.close(() => {
          relay?.server.close(() => resolve());
        });
      });
      relay = undefined;
    }
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("registers an account, rejects case-insensitive duplicates, and stores scrypt hash without loginSecret", async () => {
    const { baseUrl, server } = await setup();
    const loginSecret = makeLoginSecret("alice-secret");

    const res = await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "Alice_01",
        loginSecret,
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      }),
    });

    expect(res.status).toBe(201);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toEqual({ username: "alice_01" });
    expect(body.token).toBeUndefined();

    // Case-insensitive duplicate must be rejected with 409.
    const dup = await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "ALICE_01",
        loginSecret: makeLoginSecret("other"),
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      }),
    });
    expect(dup.status).toBe(409);

    // Inspect stored record: canonical lowercase username, scrypt hash, never loginSecret.
    const stored = await server.accountStore.getAccount("Alice_01");
    expect(stored).not.toBeNull();
    expect(stored!.username).toBe("alice_01");
    expect(stored!.passwordHash).not.toBe(loginSecret);
    expect(Buffer.from(stored!.passwordHash, "base64")).toHaveLength(64);
    expect(Buffer.from(stored!.passwordSalt, "base64")).toHaveLength(16);
    expect(JSON.stringify(stored)).not.toContain(loginSecret);
    expect(await verifyLoginSecret(loginSecret, stored)).toBe(true);
  });

  it("rejects invalid usernames, malformed loginSecrets, invalid public keys, and >8 KiB bodies", async () => {
    const { baseUrl } = await setup();
    const validSecret = makeLoginSecret("valid");

    const badRequests = [
      {
        username: "ab",
        loginSecret: validSecret,
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      },
      {
        username: "bad-name!",
        loginSecret: validSecret,
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      },
      {
        username: "a".repeat(33),
        loginSecret: validSecret,
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      },
      {
        username: "valid_user",
        loginSecret: "not-base64!!!",
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      },
      {
        username: "valid_user",
        loginSecret: Buffer.from("too-short").toString("base64"),
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      },
      {
        username: "valid_user",
        loginSecret: validSecret,
        rsaPublicKeySpki: "not*valid*b64",
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      },
    ];

    for (const payload of badRequests) {
      const res = await fetch(`${baseUrl}/api/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      expect(res.status).toBe(400);
    }

    const huge = await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "valid_user",
        loginSecret: validSecret,
        rsaPublicKeySpki: "A".repeat(9000),
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      }),
    });
    expect(huge.status).toBe(413);
  });

  it("logs in successfully and returns the exact same error for wrong password and unknown username", async () => {
    const { baseUrl } = await setup();
    const aliceSecret = makeLoginSecret("alice-pw");

    await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "Alice",
        loginSecret: aliceSecret,
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      }),
    });

    const okRes = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "ALICE", loginSecret: aliceSecret }),
    });
    expect(okRes.status).toBe(200);
    const okData = (await okRes.json()) as Record<string, unknown>;
    expect(okData.username).toBe("alice");
    expect(typeof okData.token).toBe("string");
    expect(typeof okData.expiresAt).toBe("number");
    expect(okData.rsaPublicKeySpki).toBe(RSA_KEY_1);
    expect(okData.ecdsaPublicKeySpki).toBe(ECDSA_KEY_1);

    const wrongPwRes = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "alice",
        loginSecret: makeLoginSecret("wrong-pw"),
      }),
    });
    const unknownRes = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "nobody_here",
        loginSecret: makeLoginSecret("wrong-pw"),
      }),
    });

    expect(wrongPwRes.status).toBe(401);
    expect(unknownRes.status).toBe(401);
    expect(await wrongPwRes.json()).toEqual({
      error: "invalid username or password",
    });
    expect(await unknownRes.json()).toEqual({
      error: "invalid username or password",
    });
  });

  it("rate-limits login after 5 failures and unlocks after 5 minutes using a fake clock", async () => {
    let now = 1_000_000;
    const { baseUrl } = await setup({ now: () => now });
    const realSecret = makeLoginSecret("real");
    const badSecret = makeLoginSecret("bad");

    await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "bob",
        loginSecret: realSecret,
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      }),
    });

    for (let i = 0; i < MAX_LOGIN_FAILURES; i += 1) {
      const fail = await fetch(`${baseUrl}/api/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "bob", loginSecret: badSecret }),
      });
      expect(fail.status).toBe(401);
    }

    // 6th attempt (even with correct secret!) is locked with 429.
    const locked = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "bob", loginSecret: realSecret }),
    });
    expect(locked.status).toBe(429);

    // Advance 4 minutes 59 seconds -> still locked.
    now += LOGIN_LOCK_MS - 1000;
    const stillLocked = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "bob", loginSecret: realSecret }),
    });
    expect(stillLocked.status).toBe(429);

    // Advance past 5 minutes -> unlocked, and successful login resets counter.
    now += 1000;
    const unlocked = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "bob", loginSecret: realSecret }),
    });
    expect(unlocked.status).toBe(200);
  });

  it("rate-limits registrations to 10 per IP per hour", async () => {
    let now = 5_000_000;
    const { baseUrl } = await setup({ now: () => now });
    const secret = makeLoginSecret("pw");

    for (let i = 0; i < 10; i += 1) {
      const res = await fetch(`${baseUrl}/api/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: `user_${i}`,
          loginSecret: secret,
          rsaPublicKeySpki: RSA_KEY_1,
          ecdsaPublicKeySpki: ECDSA_KEY_1,
        }),
      });
      expect(res.status).toBe(201);
    }

    const eleventh = await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "user_10",
        loginSecret: secret,
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      }),
    });
    expect(eleventh.status).toBe(429);

    now += 60 * 60 * 1000 + 1;
    const afterHour = await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "user_10",
        loginSecret: secret,
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      }),
    });
    expect(afterHour.status).toBe(201);
  });

  it("expires session tokens after 12 hours, renews while WebSocket is open, and stores only SHA-256 hash", async () => {
    let now = 10_000_000;
    const store = new SessionStore({ now: () => now, cleanupIntervalMs: 0 });
    const issued = store.createSession("Alice");

    expect(Buffer.from(issued.token, "base64url")).toHaveLength(32);
    expect(store.validateSession(issued.token)?.username).toBe("alice");

    // Verify raw token is never kept in SessionStore's internal map.
    const rawKeys = [...(store as unknown as { sessions: Map<string, unknown> }).sessions.keys()];
    expect(rawKeys).toHaveLength(1);
    expect(rawKeys[0]).not.toBe(issued.token);
    expect(rawKeys[0]).toBe(
      crypto.createHash("sha256").update(issued.token, "utf8").digest("hex"),
    );

    // Advance 11 hours and renew -> extends another 12 hours.
    now += 11 * 60 * 60 * 1000;
    expect(store.renewSession(issued.token)).not.toBeNull();

    // At +11h + 2h = 13h from issue (2h after renewal), token is still valid.
    now += 2 * 60 * 60 * 1000;
    expect(store.validateSession(issued.token)?.username).toBe("alice");

    // Advance full 12h after renewal without renewing -> expired and pruned.
    now += SESSION_TTL_MS;
    expect(store.validateSession(issued.token)).toBeNull();
    expect(store.size).toBe(0);
    store.close();
  });

  it("invalidates tokens on logout for both HTTP and WebSocket auth", async () => {
    const { baseUrl, port } = await setup();
    const secret = makeLoginSecret("logout-user");

    await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "carol",
        loginSecret: secret,
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      }),
    });

    const loginRes = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "carol", loginSecret: secret }),
    });
    const { token } = (await loginRes.json()) as { token: string };

    const logoutRes = await fetch(`${baseUrl}/api/logout`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(logoutRes.status).toBe(200);

    // Token no longer accepted by HTTP endpoints.
    const lookupAfterLogout = await fetch(`${baseUrl}/api/users/carol/keys`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(lookupAfterLogout.status).toBe(401);

    // Token no longer accepted by WebSocket auth.
    const wsReply = await new Promise<Record<string, unknown>>((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}`);
      ws.on("open", () => {
        ws.send(JSON.stringify({ control: "auth", token }));
      });
      ws.on("message", (data) => {
        resolve(JSON.parse(data.toString("utf8")) as Record<string, unknown>);
      });
      ws.on("error", reject);
    });
    expect(wsReply).toEqual({ control: "error", reason: "auth-failed" });
  });

  it("requires a token for key lookup and requires correct loginSecret for key replacement", async () => {
    const { baseUrl } = await setup();
    const secret = makeLoginSecret("dave-pw");

    await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "Dave",
        loginSecret: secret,
        rsaPublicKeySpki: RSA_KEY_1,
        ecdsaPublicKeySpki: ECDSA_KEY_1,
      }),
    });

    // Lookup without token -> 401.
    const unauthLookup = await fetch(`${baseUrl}/api/users/dave/keys`);
    expect(unauthLookup.status).toBe(401);

    const loginRes = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "dave", loginSecret: secret }),
    });
    const { token } = (await loginRes.json()) as { token: string };

    // Lookup with token -> 200 (case-insensitive) and 404 for missing user.
    const lookup = await fetch(`${baseUrl}/api/users/DAVE/keys`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(lookup.status).toBe(200);
    expect(await lookup.json()).toEqual({
      username: "dave",
      rsaPublicKeySpki: RSA_KEY_1,
      ecdsaPublicKeySpki: ECDSA_KEY_1,
    });

    const missing = await fetch(`${baseUrl}/api/users/unknown_person/keys`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(missing.status).toBe(404);

    // Key replacement with wrong loginSecret -> 401.
    const badRotate = await fetch(`${baseUrl}/api/keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        loginSecret: makeLoginSecret("wrong"),
        rsaPublicKeySpki: RSA_KEY_2,
        ecdsaPublicKeySpki: ECDSA_KEY_2,
      }),
    });
    expect(badRotate.status).toBe(401);

    // Key replacement with correct loginSecret -> 200 and persisted.
    const goodRotate = await fetch(`${baseUrl}/api/keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        loginSecret: secret,
        rsaPublicKeySpki: RSA_KEY_2,
        ecdsaPublicKeySpki: ECDSA_KEY_2,
      }),
    });
    expect(goodRotate.status).toBe(200);

    const afterRotate = await fetch(`${baseUrl}/api/users/dave/keys`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(await afterRotate.json()).toEqual({
      username: "dave",
      rsaPublicKeySpki: RSA_KEY_2,
      ecdsaPublicKeySpki: ECDSA_KEY_2,
    });
  });

  it("enforces CORS for ALLOWED_ORIGIN and falls back to JsonFileAccountStore when node:sqlite fails", async () => {
    const dir = makeTempDir();
    const { baseUrl } = await setup({
      dataDir: dir,
      allowedOrigin: "https://chat.example.edu",
    });

    const health = await fetch(`${baseUrl}/health`);
    expect(health.headers.get("access-control-allow-origin")).toBe(
      "https://chat.example.edu",
    );

    const jsonDir = makeTempDir();
    const fallbackStore = await createAccountStore({
      dataDir: jsonDir,
      importSqlite: async () => {
        throw new Error("node:sqlite disabled");
      },
    });
    expect(fallbackStore).toBeInstanceOf(JsonFileAccountStore);
    await fallbackStore.createAccount({
      username: "Eve",
      passwordHash: "aGFzaA==",
      passwordSalt: "c2FsdA==",
      createdAt: 12345,
      rsaPublicKeySpki: RSA_KEY_1,
      ecdsaPublicKeySpki: ECDSA_KEY_1,
    });
    await fallbackStore.close();

    // Re-open JSON store from disk to confirm persistence.
    const reopened = new JsonFileAccountStore(path.join(jsonDir, "accounts.json"));
    expect((await reopened.getAccount("eve"))?.rsaPublicKeySpki).toBe(RSA_KEY_1);
  });
});
