import "fake-indexeddb/auto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  loginAndInspectAccount,
  loginCryptoDeps,
  registerAndUnlockAccount,
} from "../accountSession.ts";
import { createVault, openVault } from "../../../crypto/index.ts";
import {
  inspectLocalAccount,
  readDuressHashRecord,
  wipeAccountData,
} from "../../../storage/index.ts";

interface MockServerAccount {
  username: string;
  loginSecret: string;
  rsaPublicKeySpki: string;
  ecdsaPublicKeySpki: string;
}

function createMockServer() {
  const accounts = new Map<string, MockServerAccount>();
  const sessions = new Map<string, string>();
  let tokenSeq = 0;

  const fetchFn = vi.fn(
    async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input.toString();
      const path = new URL(url).pathname;
      const method = (init?.method ?? "GET").toUpperCase();
      const body =
        typeof init?.body === "string"
          ? (JSON.parse(init.body) as Record<string, unknown>)
          : undefined;
      const headers = new Headers(init?.headers);
      const auth = headers.get("Authorization");

      if (method === "POST" && path === "/api/register") {
        const username = String(body?.username ?? "").toLowerCase();
        if (accounts.has(username)) {
          return new Response(JSON.stringify({ error: "exists" }), {
            status: 409,
          });
        }
        accounts.set(username, {
          username,
          loginSecret: String(body?.loginSecret),
          rsaPublicKeySpki: String(body?.rsaPublicKeySpki),
          ecdsaPublicKeySpki: String(body?.ecdsaPublicKeySpki),
        });
        return new Response(JSON.stringify({ username }), { status: 201 });
      }

      if (method === "POST" && path === "/api/login") {
        const username = String(body?.username ?? "").toLowerCase();
        const loginSecret = String(body?.loginSecret ?? "");
        const account = accounts.get(username);
        if (!account || account.loginSecret !== loginSecret) {
          return new Response(
            JSON.stringify({ error: "invalid username or password" }),
            { status: 401 },
          );
        }
        tokenSeq += 1;
        const token = `tok-${tokenSeq}`;
        sessions.set(token, username);
        return new Response(
          JSON.stringify({
            token,
            expiresAt: Date.now() + 3600_000,
            username: account.username,
            rsaPublicKeySpki: account.rsaPublicKeySpki,
            ecdsaPublicKeySpki: account.ecdsaPublicKeySpki,
          }),
          { status: 200 },
        );
      }

      if (method === "POST" && path === "/api/logout") {
        const token = auth?.replace(/^Bearer\s+/i, "");
        if (token) {
          sessions.delete(token);
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }

      return new Response(JSON.stringify({ error: "not found" }), {
        status: 404,
      });
    },
  );

  return { fetchFn, accounts };
}

function createMemoryStorageMock(): Storage {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    clear() {
      map.clear();
    },
    getItem(key: string) {
      return map.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    removeItem(key: string) {
      map.delete(key);
    },
    setItem(key: string, value: string) {
      map.set(key, String(value));
    },
  };
}

describe("features/auth duress password & key-share vault flow", () => {
  const usersToWipe: string[] = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    while (usersToWipe.length > 0) {
      const user = usersToWipe.pop()!;
      await wipeAccountData(user).catch(() => {});
    }
  });

  it("rejects same-as-normal, wrong normal password, and short duress passwords, and stores only salted PBKDF2 hash", async () => {
    usersToWipe.push("alice");
    const server = createMockServer();
    const normalPw = "alice-normal-pw-123";
    const duressPw = "alice-duress-pw-999";

    const session = await registerAndUnlockAccount(
      "alice",
      normalPw,
      normalPw,
      { apiBaseUrl: "http://localhost:8080", fetchFn: server.fetchFn },
    );

    await expect(
      session.setDuressPassword(normalPw, "short123", "short123"),
    ).rejects.toThrow("at least 10 characters");

    await expect(
      session.setDuressPassword(normalPw, normalPw, normalPw),
    ).rejects.toThrow("must differ");

    await expect(
      session.setDuressPassword("wrong-normal-pw", duressPw, duressPw),
    ).rejects.toThrow("incorrect");

    await session.setDuressPassword(normalPw, duressPw, duressPw);

    const storedRecord = await readDuressHashRecord("alice");
    expect(storedRecord).not.toBeNull();
    expect(storedRecord?.iterations).toBe(310_000);
    expect(storedRecord?.saltB64).toBeTruthy();
    expect(storedRecord?.hashB64).toBeTruthy();
    expect(storedRecord?.hashB64).not.toContain(duressPw);
    expect(JSON.stringify(storedRecord)).not.toContain(duressPw);

    await session.logout();
  });

  it("wipes local account DB & browser storage on duress login without calling fetch, opens decoy mode with no storage writes, and preserves other accounts", async () => {
    usersToWipe.push("alice", "bob");
    const mockLocalStorage = createMemoryStorageMock();
    const mockSessionStorage = createMemoryStorageMock();
    mockLocalStorage.setItem("e2ee-test", "value");
    mockSessionStorage.setItem("e2ee-session", "value");

    vi.stubGlobal("localStorage", mockLocalStorage);
    vi.stubGlobal("sessionStorage", mockSessionStorage);

    const localSetSpy = vi.spyOn(mockLocalStorage, "setItem");
    const sessionSetSpy = vi.spyOn(mockSessionStorage, "setItem");

    const server = createMockServer();
    const alicePw = "alice-normal-pw-123";
    const aliceDuressPw = "alice-duress-pw-999";
    const bobPw = "bob-normal-pw-456";

    const alice = await registerAndUnlockAccount("alice", alicePw, alicePw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    const bob = await registerAndUnlockAccount("bob", bobPw, bobPw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });

    await alice.appendMessage("general", {
      id: "m1",
      from: "alice",
      text: "Sensitive local message",
      ts: 1000,
      isOwn: true,
    });
    await alice.setDuressPassword(alicePw, aliceDuressPw, aliceDuressPw);
    await alice.logout();
    await bob.logout();

    // Spy on both PBKDF2 derivation hooks across normal login and duress login.
    const loginSecretSpy = vi.spyOn(loginCryptoDeps, "deriveLoginSecret");
    const duressVerifySpy = vi.spyOn(loginCryptoDeps, "verifyDuressPassword");

    // 1. Normal login derives BOTH secrets.
    const normalLogin = await loginAndInspectAccount("alice", alicePw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    expect(normalLogin.status).toBe("authenticated");
    expect(loginSecretSpy).toHaveBeenCalledTimes(1);
    expect(duressVerifySpy).toHaveBeenCalledTimes(1);
    if (normalLogin.status === "authenticated") {
      await normalLogin.session.logout();
    }

    loginSecretSpy.mockClear();
    duressVerifySpy.mockClear();
    server.fetchFn.mockClear();
    localSetSpy.mockClear();
    sessionSetSpy.mockClear();

    // 2. Duress login derives BOTH secrets, makes ZERO fetch calls, wipes DB & storage, and returns decoy data.
    const duressLogin = await loginAndInspectAccount("alice", aliceDuressPw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });

    expect(loginSecretSpy).toHaveBeenCalledTimes(1);
    expect(duressVerifySpy).toHaveBeenCalledTimes(1);
    expect(server.fetchFn).not.toHaveBeenCalled();

    expect(duressLogin.status).toBe("decoy");
    if (duressLogin.status !== "decoy") {
      throw new Error("Expected decoy mode");
    }

    expect(duressLogin.decoy.contacts.map((c) => c.username)).toEqual([
      "mum",
      "ravi",
      "study_group",
    ]);
    expect(Object.keys(duressLogin.decoy.roomHistories).length).toBe(3);
    expect(
      JSON.stringify(duressLogin.decoy).toLowerCase(),
    ).not.toContain("duress");
    expect(
      JSON.stringify(duressLogin.decoy).toLowerCase(),
    ).not.toContain("decoy");

    // Local IndexedDB for alice (including duress hash in meta) and browser storage are wiped.
    const afterWipe = await inspectLocalAccount("alice");
    expect(afterWipe.identity).toBeNull();
    expect(afterWipe.vaultSalt).toBeNull();
    expect(afterWipe.vaultOk).toBeNull();
    expect(await readDuressHashRecord("alice")).toBeNull();
    expect(mockLocalStorage.length).toBe(0);
    expect(mockSessionStorage.length).toBe(0);
    expect(localSetSpy).not.toHaveBeenCalled();
    expect(sessionSetSpy).not.toHaveBeenCalled();

    // Server account for alice was NOT deleted, and a second login with the
    // former duress password now hits the server and fails with the generic error.
    expect(server.accounts.has("alice")).toBe(true);
    await expect(
      loginAndInspectAccount("alice", aliceDuressPw, {
        apiBaseUrl: "http://localhost:8080",
        fetchFn: server.fetchFn,
      }),
    ).rejects.toThrow("invalid username or password");

    // Bob's account and normal login still work completely untouched.
    const bobLogin = await loginAndInspectAccount("bob", bobPw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    expect(bobLogin.status).toBe("authenticated");
    if (bobLogin.status === "authenticated") {
      await bobLogin.session.logout();
    }
  });

  it("encrypts key-share envelopes for ONLY the intended recipient and persists received shares in the encrypted vault", async () => {
    usersToWipe.push("alice", "bob", "carol");
    const server = createMockServer();
    const pw = "shared-test-pw-123";

    const alice = await registerAndUnlockAccount("alice", pw, pw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    const bob = await registerAndUnlockAccount("bob", pw, pw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    const carol = await registerAndUnlockAccount("carol", pw, pw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });

    const aliceRegistry = await alice.getPeerRegistry();
    const bobRegistry = await bob.getPeerRegistry();
    const carolRegistry = await carol.getPeerRegistry();

    // Pin keys in DM rooms
    await aliceRegistry.handleIncomingEnvelope(
      await bobRegistry.createHelloEnvelope("dm:alice:bob", 100),
    );
    await bobRegistry.handleIncomingEnvelope(
      await aliceRegistry.createHelloEnvelope("dm:alice:bob", 101),
    );
    await aliceRegistry.handleIncomingEnvelope(
      await carolRegistry.createHelloEnvelope("dm:alice:carol", 102),
    );
    await carolRegistry.handleIncomingEnvelope(
      await aliceRegistry.createHelloEnvelope("dm:alice:carol", 103),
    );

    const vault = await createVault("group vault secret text", 3, 2);
    const share1Hex = vault.shares[0].split(":")[1];
    const share2Hex = vault.shares[1].split(":")[1];

    const envForBob = await aliceRegistry.encryptKeyShareEnvelope(
      "dm:alice:bob",
      "bob",
      {
        vaultId: vault.vaultId,
        shareIndex: 1,
        threshold: 2,
        total: 3,
        shareHex: share1Hex,
      },
      200,
    );
    const envForCarol = await aliceRegistry.encryptKeyShareEnvelope(
      "dm:alice:carol",
      "carol",
      {
        vaultId: vault.vaultId,
        shareIndex: 2,
        threshold: 2,
        total: 3,
        shareHex: share2Hex,
      },
      201,
    );

    // wrappedKeys contains ONLY the single intended recipient.
    expect(Object.keys(envForBob.wrappedKeys)).toEqual(["bob"]);
    expect(Object.keys(envForCarol.wrappedKeys)).toEqual(["carol"]);

    // Bob receives and persists share 1 into his encrypted vault.
    const bobRes = await bobRegistry.handleIncomingEnvelope(envForBob);
    expect(bobRes.action).toBe("key-share");
    if (bobRes.action !== "key-share") {
      throw new Error("Expected key-share");
    }
    await bob.addReceivedShare({
      id: `${bobRes.keyShare.vaultId}:${bobRes.keyShare.shareIndex}:${bobRes.from}:${bobRes.ts}`,
      vaultId: bobRes.keyShare.vaultId,
      share: `${bobRes.keyShare.shareIndex}:${bobRes.keyShare.shareHex}`,
      shareIndex: bobRes.keyShare.shareIndex,
      threshold: bobRes.keyShare.threshold,
      total: bobRes.keyShare.total,
      from: bobRes.from,
      receivedAt: bobRes.ts,
    });
    await bob.logout();

    // Relogin restores received shares from encrypted IndexedDB.
    const bobRelogin = await loginAndInspectAccount("bob", pw, {
      apiBaseUrl: "http://localhost:8080",
      fetchFn: server.fetchFn,
    });
    expect(bobRelogin.status).toBe("authenticated");
    if (bobRelogin.status !== "authenticated") {
      throw new Error("Expected authenticated bob");
    }
    const bobSavedShares = bobRelogin.session.getReceivedShares();
    expect(bobSavedShares).toHaveLength(1);
    expect(bobSavedShares[0].vaultId).toBe(vault.vaultId);

    const carolRes = await carolRegistry.handleIncomingEnvelope(envForCarol);
    expect(carolRes.action).toBe("key-share");
    if (carolRes.action !== "key-share") {
      throw new Error("Expected key-share");
    }
    const carolShareStr = `${carolRes.keyShare.shareIndex}:${carolRes.keyShare.shareHex}`;

    await expect(
      openVault(vault.vaultBlob, [bobSavedShares[0].share, carolShareStr]),
    ).resolves.toBe("group vault secret text");

    await alice.logout();
    await bobRelogin.session.logout();
    await carol.logout();
  });
});
