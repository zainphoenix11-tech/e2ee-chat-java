import "fake-indexeddb/auto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  confirmNewDeviceKeys,
  getDmRoomId,
  loginAndInspectAccount,
  registerAndUnlockAccount,
  replaceServerKeysWithLocal,
} from "../accountSession.ts";
import {
  inspectLocalAccount,
  wipeAccountData,
} from "../../../storage/index.ts";

interface MockServerAccount {
  username: string;
  loginSecret: string;
  rsaPublicKeySpki: string;
  ecdsaPublicKeySpki: string;
}

function createMockAccountServerFetch() {
  const accounts = new Map<string, MockServerAccount>();
  const sessions = new Map<string, string>();
  const requests: Array<{
    url: string;
    method: string;
    body?: Record<string, unknown>;
    auth?: string;
  }> = [];
  let tokenSeq = 0;

  const fetchFn = (async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = typeof input === "string" ? input : input.toString();
    const path = new URL(url).pathname;
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    const auth = headers.get("Authorization") ?? undefined;
    const parsedBody =
      typeof init?.body === "string"
        ? (JSON.parse(init.body) as Record<string, unknown>)
        : undefined;

    requests.push({ url: path, method, body: parsedBody, auth });

    if (method === "POST" && path === "/api/register") {
      const username = String(parsedBody?.username ?? "").toLowerCase();
      if (accounts.has(username)) {
        return new Response(JSON.stringify({ error: "username already exists" }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        });
      }
      accounts.set(username, {
        username,
        loginSecret: String(parsedBody?.loginSecret),
        rsaPublicKeySpki: String(parsedBody?.rsaPublicKeySpki),
        ecdsaPublicKeySpki: String(parsedBody?.ecdsaPublicKeySpki),
      });
      return new Response(JSON.stringify({ username }), {
        status: 201,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (method === "POST" && path === "/api/login") {
      const username = String(parsedBody?.username ?? "").toLowerCase();
      const loginSecret = String(parsedBody?.loginSecret ?? "");
      const account = accounts.get(username);
      if (!account || account.loginSecret !== loginSecret) {
        return new Response(
          JSON.stringify({ error: "invalid username or password" }),
          {
            status: 401,
            headers: { "Content-Type": "application/json" },
          },
        );
      }
      tokenSeq += 1;
      const token = `tok-${tokenSeq}`;
      sessions.set(token, username);
      return new Response(
        JSON.stringify({
          token,
          expiresAt: Date.now() + 12 * 3600 * 1000,
          username: account.username,
          rsaPublicKeySpki: account.rsaPublicKeySpki,
          ecdsaPublicKeySpki: account.ecdsaPublicKeySpki,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (method === "POST" && path === "/api/logout") {
      const token = auth?.replace(/^Bearer\s+/i, "");
      if (token) {
        sessions.delete(token);
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (method === "GET" && path.startsWith("/api/users/") && path.endsWith("/keys")) {
      const token = auth?.replace(/^Bearer\s+/i, "");
      if (!token || !sessions.has(token)) {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      const target = decodeURIComponent(
        path.slice("/api/users/".length, -"/keys".length),
      ).toLowerCase();
      const account = accounts.get(target);
      if (!account) {
        return new Response(JSON.stringify({ error: "user not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(
        JSON.stringify({
          username: account.username,
          rsaPublicKeySpki: account.rsaPublicKeySpki,
          ecdsaPublicKeySpki: account.ecdsaPublicKeySpki,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (method === "POST" && path === "/api/keys") {
      const token = auth?.replace(/^Bearer\s+/i, "");
      const username = token ? sessions.get(token) : undefined;
      if (!username) {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      const account = accounts.get(username);
      if (!account || account.loginSecret !== parsedBody?.loginSecret) {
        return new Response(
          JSON.stringify({ error: "invalid username or password" }),
          { status: 401, headers: { "Content-Type": "application/json" } },
        );
      }
      account.rsaPublicKeySpki = String(parsedBody?.rsaPublicKeySpki);
      account.ecdsaPublicKeySpki = String(parsedBody?.ecdsaPublicKeySpki);
      return new Response(
        JSON.stringify({
          username: account.username,
          rsaPublicKeySpki: account.rsaPublicKeySpki,
          ecdsaPublicKeySpki: account.ecdsaPublicKeySpki,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }) as typeof fetch;

  return { fetchFn, accounts, sessions, requests };
}

describe("features/auth/accountSession", () => {
  const usersToWipe: string[] = [];

  afterEach(async () => {
    vi.unstubAllGlobals();
    while (usersToWipe.length > 0) {
      const u = usersToWipe.pop()!;
      await wipeAccountData(u).catch(() => {});
    }
  });

  it("stores nothing locally when server rejects registration (409) and never sends real password", async () => {
    usersToWipe.push("alice");
    const server = createMockAccountServerFetch();

    // Seed server with existing alice from another client
    server.accounts.set("alice", {
      username: "alice",
      loginSecret: "existing-secret",
      rsaPublicKeySpki: "existing-rsa",
      ecdsaPublicKeySpki: "existing-ecdsa",
    });

    const password = "super-secret-password-123";
    await expect(
      registerAndUnlockAccount("Alice", password, password, {
        apiBaseUrl: "http://localhost:8080",
        fetchFn: server.fetchFn,
      }),
    ).rejects.toThrow("already taken");

    const local = await inspectLocalAccount("alice");
    expect(local.identity).toBeNull();
    expect(local.vaultSalt).toBeNull();
    expect(local.vaultOk).toBeNull();

    // Real password must never appear in any fetch body
    expect(JSON.stringify(server.requests)).not.toContain(password);
  });

  it("unlocks vault with correct password, rejects wrong password, and persists history, pinned peers & verified fingerprints across logout/login", async () => {
    usersToWipe.push("alice", "bob");
    const localStorageSetSpy = vi.fn();
    vi.stubGlobal("localStorage", {
      setItem: localStorageSetSpy,
      getItem: vi.fn(),
      removeItem: vi.fn(),
    });

    const server = createMockAccountServerFetch();
    const alicePw = "alice-passphrase-123";
    const bobPw = "bob-passphrase-456";

    const aliceSession1 = await registerAndUnlockAccount(
      "Alice",
      alicePw,
      alicePw,
      { apiBaseUrl: "http://localhost:8080", fetchFn: server.fetchFn },
    );
    const bobSession = await registerAndUnlockAccount("Bob", bobPw, bobPw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });

    const aliceRoom1 = await aliceSession1.createRoomSessionStore("room-1");
    const bobRoom1 = await bobSession.createRoomSessionStore("room-1");

    // Pin Bob on Alice's side and mark verified
    await aliceRoom1.handleIncomingEnvelope(await bobRoom1.createHelloEnvelope(1000));
    expect(await aliceRoom1.markVerified("bob")).toBe(true);

    // Save a normal message and verify an expiresAt message is never persisted
    await aliceSession1.appendMessage("room-1", {
      id: "m1",
      from: "bob",
      text: "Hello persistent world",
      ts: 1001,
      isOwn: false,
    });
    await aliceSession1.appendMessage("room-1", {
      id: "m-ephemeral",
      from: "bob",
      text: "Self destruct message",
      ts: 1002,
      isOwn: false,
      expiresAt: Date.now() + 10_000,
    });

    const aliceOriginalRsa = aliceRoom1.rsaSpkiB64;
    await aliceSession1.logout();
    expect(aliceSession1.getToken()).toBeNull();
    expect(aliceSession1.getRoomHistory("room-1")).toEqual([]);

    // Wrong password stays logged out
    await expect(
      loginAndInspectAccount("alice", "wrong-password-123", {
        apiBaseUrl: "http://localhost:8080",
        fetchFn: server.fetchFn,
      }),
    ).rejects.toThrow("invalid username or password");

    // Correct password unlocks and restores everything
    const loginRes = await loginAndInspectAccount("alice", alicePw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    expect(loginRes.status).toBe("authenticated");
    if (loginRes.status !== "authenticated") {
      throw new Error("Expected authenticated login");
    }

    const aliceSession2 = loginRes.session;
    const restoredHistory = aliceSession2.getRoomHistory("room-1");
    expect(restoredHistory.map((m) => m.text)).toEqual([
      "Hello persistent world",
    ]);
    expect(restoredHistory.some((m) => m.id === "m-ephemeral")).toBe(false);

    const aliceRoomRestored = await aliceSession2.createRoomSessionStore("room-1");
    expect(aliceRoomRestored.rsaSpkiB64).toBe(aliceOriginalRsa);
    expect(aliceRoomRestored.getKeybook().has("bob")).toBe(true);
    expect(await aliceRoomRestored.isVerified("bob")).toBe(true);

    // localStorage was never used for fingerprints
    expect(localStorageSetSpy).not.toHaveBeenCalled();

    // Second account in the same browser has completely separate data
    expect(bobSession.getRoomHistory("room-1")).toEqual([]);
    expect(bobSession.getPinnedPeersSnapshot()).toEqual({});

    await aliceSession2.logout();
    await bobSession.logout();
  });

  it("does not replace server keys on a new device without explicit confirmation, and handles remote key replacement", async () => {
    usersToWipe.push("carol");
    const server = createMockAccountServerFetch();
    const carolPw = "carol-passphrase-123";

    // Register Carol on "device 1"
    const device1 = await registerAndUnlockAccount("carol", carolPw, carolPw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    const device1Rsa = server.accounts.get("carol")?.rsaPublicKeySpki;
    await device1.logout();

    // Simulate "device 2" (wiped local IndexedDB for carol while server still has device 1 keys)
    await wipeAccountData("carol");

    const newDeviceLogin = await loginAndInspectAccount("carol", carolPw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    expect(newDeviceLogin.status).toBe("needs-decision");
    if (newDeviceLogin.status !== "needs-decision") {
      throw new Error("Expected new-device decision");
    }
    expect(newDeviceLogin.decision.kind).toBe("new-device");

    // Server keys MUST NOT be replaced before user confirmation
    expect(server.accounts.get("carol")?.rsaPublicKeySpki).toBe(device1Rsa);
    expect((await inspectLocalAccount("carol")).identity).toBeNull();

    // Now user confirms creating new keys
    if (newDeviceLogin.decision.kind !== "new-device") {
      throw new Error("Expected new-device");
    }
    const device2 = await confirmNewDeviceKeys(newDeviceLogin.decision, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    const device2Rsa = server.accounts.get("carol")?.rsaPublicKeySpki;
    expect(device2Rsa).toBeTruthy();
    expect(device2Rsa).not.toBe(device1Rsa);

    // Now simulate Case (c): server keys differ from local keys
    const accountRecord = server.accounts.get("carol")!;
    accountRecord.rsaPublicKeySpki = "other-device-rsa-spki";
    accountRecord.ecdsaPublicKeySpki = "other-device-ecdsa-spki";
    await device2.logout();

    const mismatchLogin = await loginAndInspectAccount("carol", carolPw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    expect(mismatchLogin.status).toBe("needs-decision");
    if (
      mismatchLogin.status !== "needs-decision" ||
      mismatchLogin.decision.kind !== "keys-replaced"
    ) {
      throw new Error("Expected keys-replaced decision");
    }

    const restored = await replaceServerKeysWithLocal(mismatchLogin.decision, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    expect(server.accounts.get("carol")?.rsaPublicKeySpki).toBe(device2Rsa);
    await restored.logout();
  });

  it("adds contacts storing directoryKeys, detects mismatched hellos, keeps contacts separate per account, and deletes DM history on removal", async () => {
    usersToWipe.push("alice", "bob", "charlie");
    const server = createMockAccountServerFetch();
    const alicePw = "alice-passphrase-123";
    const bobPw = "bob-passphrase-456";
    const charliePw = "charlie-passphrase-789";

    const alice1 = await registerAndUnlockAccount("Alice", alicePw, alicePw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    const bob = await registerAndUnlockAccount("Bob", bobPw, bobPw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    const charlie = await registerAndUnlockAccount(
      "Charlie",
      charliePw,
      charliePw,
      {
        apiBaseUrl: "http://localhost:8080",
        fetchFn: server.fetchFn,
      },
    );

    // Rejects unknown users ("No such user"), self, duplicates, and invalid usernames
    await expect(alice1.addContact("unknown_user")).rejects.toThrow(
      "No such user",
    );
    await expect(alice1.addContact("alice")).rejects.toThrow("yourself");
    await expect(alice1.addContact("ab")).rejects.toThrow("3-32 characters");

    const bobContact = await alice1.addContact("Bob");
    expect(bobContact.username).toBe("bob");
    expect(bobContact.directoryKeys.rsaSpkiB64).toBe(
      server.accounts.get("bob")?.rsaPublicKeySpki,
    );
    expect(bobContact.directoryKeys.ecdsaSpkiB64).toBe(
      server.accounts.get("bob")?.ecdsaPublicKeySpki,
    );
    await expect(alice1.addContact("bob")).rejects.toThrow("already in your contacts");

    // Contacts are separate per account
    expect(bob.getContacts()).toEqual([]);

    // Adding Charlie and feeding a hello that mismatches Charlie's directoryKeys
    // triggers the blocked state
    await alice1.addContact("charlie");
    const dmCharlie = getDmRoomId("alice", "charlie");
    const charlieAccount = server.accounts.get("charlie")!;
    charlieAccount.rsaPublicKeySpki = "tampered-rsa-spki";
    await alice1.removeContact("charlie");
    await alice1.addContact("charlie");
    const charlieRegistry = await alice1.getPeerRegistry();
    const realCharlieRegistry = await charlie.getPeerRegistry();
    const realCharlieHello = await realCharlieRegistry.createHelloEnvelope(
      dmCharlie,
      2000,
    );
    const mismatchRes = await charlieRegistry.handleIncomingEnvelope(realCharlieHello);
    expect(mismatchRes.action).toBe("key-changed");
    expect(charlieRegistry.isPeerBlocked("charlie")).toBe(true);

    // Persist DM history with Bob, ensure expiresAt is not saved, then verify
    // removal deletes Bob's contact and local DM history across logout/login.
    const dmBob = getDmRoomId("alice", "bob");
    await alice1.appendMessage(dmBob, {
      id: "dm-1",
      from: "bob",
      text: "Secret DM",
      ts: 3000,
      isOwn: false,
    });
    await alice1.appendMessage(dmBob, {
      id: "dm-ephemeral",
      from: "bob",
      text: "Disappearing",
      ts: 3001,
      isOwn: false,
      expiresAt: Date.now() + 10_000,
    });

    await alice1.logout();

    const loginRes = await loginAndInspectAccount("alice", alicePw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    expect(loginRes.status).toBe("authenticated");
    if (loginRes.status !== "authenticated") {
      throw new Error("Expected authenticated session");
    }
    const alice2 = loginRes.session;
    expect(alice2.getContacts().map((c) => c.username)).toEqual(["bob", "charlie"]);
    expect(alice2.getRoomHistory(dmBob).map((m) => m.text)).toEqual(["Secret DM"]);

    // Removing Bob deletes contact and DM history permanently.
    const removedRoom = await alice2.removeContact("bob");
    expect(removedRoom).toBe(dmBob);
    expect(alice2.getContacts().map((c) => c.username)).toEqual(["charlie"]);
    expect(alice2.getRoomHistory(dmBob)).toEqual([]);
    await alice2.logout();

    const loginRes2 = await loginAndInspectAccount("alice", alicePw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    if (loginRes2.status !== "authenticated") {
      throw new Error("Expected authenticated session");
    }
    expect(loginRes2.session.getContacts().map((c) => c.username)).toEqual([
      "charlie",
    ]);
    expect(loginRes2.session.getRoomHistory(dmBob)).toEqual([]);

    await loginRes2.session.logout();
    await bob.logout();
    await charlie.logout();
  });
});
