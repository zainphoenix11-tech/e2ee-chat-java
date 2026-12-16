import crypto from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import WebSocket from "ws";
import { startServer, type RelayServer } from "./index.js";
import {
  DEFAULT_AUTH_TIMEOUT_MS,
  MAX_ROOM_MEMBERS,
  MAX_ROOMS_PER_SOCKET,
} from "./relay.js";
import { MAX_FRAME_BYTES } from "./validator.js";

interface TestClient {
  ws: WebSocket;
  messages: string[];
  waitForMessage: (predicate?: (msg: string) => boolean) => Promise<string>;
  waitForClose: () => Promise<void>;
}

const SAMPLE_RSA_SPKI = Buffer.from("sample-rsa-spki-public-key-bytes").toString("base64");
const SAMPLE_ECDSA_SPKI = Buffer.from("sample-ecdsa-spki-public-key-bytes").toString("base64");

function makeLoginSecret(label: string): string {
  return crypto.createHash("sha256").update(label, "utf8").digest("base64");
}

async function registerAndLogin(
  port: number,
  username: string,
  secretLabel: string = username,
): Promise<{ token: string; username: string }> {
  const loginSecret = makeLoginSecret(secretLabel);
  const regRes = await fetch(`http://127.0.0.1:${port}/api/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username,
      loginSecret,
      rsaPublicKeySpki: SAMPLE_RSA_SPKI,
      ecdsaPublicKeySpki: SAMPLE_ECDSA_SPKI,
    }),
  });
  if (regRes.status !== 201) {
    throw new Error(`Register failed with status ${regRes.status}`);
  }

  const loginRes = await fetch(`http://127.0.0.1:${port}/api/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, loginSecret }),
  });
  if (loginRes.status !== 200) {
    throw new Error(`Login failed with status ${loginRes.status}`);
  }
  const data = (await loginRes.json()) as { token: string; username: string };
  return { token: data.token, username: data.username };
}

function connectClient(port: number): Promise<TestClient> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`);
    const messages: string[] = [];
    const waiters: Array<{
      predicate: (msg: string) => boolean;
      resolve: (msg: string) => void;
    }> = [];
    let closed = false;
    const closeWaiters: Array<() => void> = [];

    ws.on("message", (data) => {
      const raw = data.toString("utf8");
      const waiterIndex = waiters.findIndex((w) => w.predicate(raw));
      if (waiterIndex !== -1) {
        const [matched] = waiters.splice(waiterIndex, 1);
        matched.resolve(raw);
        return;
      }
      messages.push(raw);
    });

    ws.on("close", () => {
      closed = true;
      while (closeWaiters.length > 0) {
        closeWaiters.shift()?.();
      }
    });

    ws.on("open", () => {
      resolve({
        ws,
        messages,
        waitForMessage(predicate = () => true) {
          const existingIndex = messages.findIndex(predicate);
          if (existingIndex !== -1) {
            const [found] = messages.splice(existingIndex, 1);
            return Promise.resolve(found);
          }
          return new Promise((res, rej) => {
            const timer = setTimeout(() => {
              rej(new Error("Timed out waiting for WebSocket message"));
            }, 2000);
            waiters.push({
              predicate,
              resolve: (msg) => {
                clearTimeout(timer);
                res(msg);
              },
            });
          });
        },
        waitForClose() {
          if (closed) {
            return Promise.resolve();
          }
          return new Promise((res, rej) => {
            const timer = setTimeout(() => {
              rej(new Error("Timed out waiting for WebSocket close"));
            }, 2000);
            closeWaiters.push(() => {
              clearTimeout(timer);
              res();
            });
          });
        },
      });
    });

    ws.on("error", reject);
  });
}

function makeEnvelope(
  roomId: string,
  from: string,
  type: string = "text",
  ct: string = "aGVsbG8=",
): string {
  return JSON.stringify({
    v: 1,
    type,
    roomId,
    from,
    ts: Date.now(),
    iv: "",
    ct,
    wrappedKeys: {},
    sig: "",
  });
}

describe("blind relay", () => {
  let relay: RelayServer | undefined;
  const openSockets: WebSocket[] = [];

  async function setupServer(
    options: { authTimeoutMs?: number } = {},
  ): Promise<number> {
    relay = await startServer(0, {
      inMemoryStore: true,
      authTimeoutMs: options.authTimeoutMs,
    });
    const address = relay.server.address();
    if (!address || typeof address === "string") {
      throw new Error("Expected server to bind to an ephemeral TCP port");
    }
    return address.port;
  }

  async function spawnClient(port: number): Promise<TestClient> {
    const client = await connectClient(port);
    openSockets.push(client.ws);
    return client;
  }

  async function spawnAuthenticatedClient(
    port: number,
    username: string,
    secretLabel: string = username,
  ): Promise<{ client: TestClient; token: string; username: string }> {
    const { token, username: canonical } = await registerAndLogin(
      port,
      username,
      secretLabel,
    );
    const client = await spawnClient(port);
    client.ws.send(JSON.stringify({ control: "auth", token }));
    const authReply = JSON.parse(await client.waitForMessage());
    expect(authReply).toEqual({ control: "auth-ok", username: canonical });
    return { client, token, username: canonical };
  }

  afterEach(async () => {
    vi.restoreAllMocks();
    for (const ws of openSockets.splice(0)) {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close();
      }
    }
    if (relay) {
      await new Promise<void>((resolve) => {
        relay?.wss.close(() => {
          relay?.server.close(() => resolve());
        });
      });
      relay = undefined;
    }
  });

  it("delivers frames between two authenticated clients in the same room without echoing back to sender", async () => {
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "Alice");
    const { client: bob } = await spawnAuthenticatedClient(port, "Bob");

    alice.ws.send(makeEnvelope("room-1", "alice", "hello"));
    await alice.waitForMessage((m) => m.includes('"presence"'));

    bob.ws.send(makeEnvelope("room-1", "bob", "hello"));
    await bob.waitForMessage((m) => m.includes('"presence"'));
    await alice.waitForMessage((m) => m.includes('"from":"bob"'));
    await alice.waitForMessage((m) => m.includes('"presence"'));

    const aliceMsg = makeEnvelope("room-1", "alice", "text", "bXNnLWZyb20tYWxpY2U=");
    const bobMsg = makeEnvelope("room-1", "bob", "text", "bXNnLWZyb20tYm9i");

    alice.ws.send(aliceMsg);
    const receivedByBob = await bob.waitForMessage((m) => m.includes("bXNnLWZyb20tYWxpY2U="));
    expect(receivedByBob).toBe(aliceMsg);

    bob.ws.send(bobMsg);
    const receivedByAlice = await alice.waitForMessage((m) => m.includes("bXNnLWZyb20tYm9i"));
    expect(receivedByAlice).toBe(bobMsg);

    // Confirm neither sender received its own message back.
    await new Promise((r) => setTimeout(r, 50));
    expect(alice.messages.some((m) => m.includes("bXNnLWZyb20tYWxpY2U="))).toBe(false);
    expect(bob.messages.some((m) => m.includes("bXNnLWZyb20tYm9i"))).toBe(false);
  });

  it("isolates clients in different rooms", async () => {
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "alice");
    const { client: charlie } = await spawnAuthenticatedClient(port, "charlie");

    alice.ws.send(makeEnvelope("room-alpha", "alice", "hello"));
    charlie.ws.send(makeEnvelope("room-beta", "charlie", "hello"));

    await alice.waitForMessage((m) => m.includes('"presence"'));
    await charlie.waitForMessage((m) => m.includes('"presence"'));

    alice.ws.send(makeEnvelope("room-alpha", "alice", "text", "c2VjcmV0"));
    await new Promise((r) => setTimeout(r, 60));

    expect(charlie.messages.some((m) => m.includes("c2VjcmV0"))).toBe(false);
  });

  it("rejects the 7th join with room-full and closes that socket", async () => {
    const port = await setupServer();

    for (let i = 1; i <= MAX_ROOM_MEMBERS; i += 1) {
      const { client } = await spawnAuthenticatedClient(port, `user_${i}`);
      client.ws.send(makeEnvelope("crowded", `user_${i}`, "hello"));
      await client.waitForMessage((m) => m.includes(`"user_${i}"`));
    }

    const { client: seventh } = await spawnAuthenticatedClient(port, "user_7");
    seventh.ws.send(makeEnvelope("crowded", "user_7", "hello"));

    const errorRaw = await seventh.waitForMessage();
    expect(JSON.parse(errorRaw)).toEqual({
      control: "error",
      reason: "room-full",
    });

    await seventh.waitForClose();
  });

  it("drops invalid frames and spoofed 'from' frames silently without forwarding", async () => {
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "alice");
    const { client: bob } = await spawnAuthenticatedClient(port, "bob");

    alice.ws.send(makeEnvelope("room-val", "alice", "hello"));
    await alice.waitForMessage((m) => m.includes('"presence"'));
    bob.ws.send(makeEnvelope("room-val", "bob", "hello"));
    await bob.waitForMessage((m) => m.includes('"presence"'));
    await alice.waitForMessage((m) => m.includes('"from":"bob"'));
    await alice.waitForMessage((m) => m.includes('"presence"'));

    const longId = "x".repeat(65);
    const oversizedPayload = "a".repeat(MAX_FRAME_BYTES + 1);

    const invalidFrames = [
      "not-valid-json{{{",
      JSON.stringify([1, 2, 3]),
      JSON.stringify({ v: 2, type: "text", roomId: "room-val", from: "alice" }),
      JSON.stringify({ v: 1, type: "unknown-type", roomId: "room-val", from: "alice" }),
      JSON.stringify({ v: 1, type: "text", roomId: "", from: "alice" }),
      JSON.stringify({ v: 1, type: "text", roomId: "room-val", from: "   " }),
      JSON.stringify({ v: 1, type: "text", roomId: longId, from: "alice" }),
      JSON.stringify({ v: 1, type: "text", roomId: "room-val", from: longId }),
      JSON.stringify({ v: 1, type: "text", roomId: "room-val", from: "alice", ct: oversizedPayload }),
      // Spoofed `from` must be dropped silently.
      makeEnvelope("room-val", "bob", "text", "c3Bvb2ZlZC1mcm9t"),
      // Frame addressed to another room must never leak to bob in room-val.
      makeEnvelope("other-room", "alice", "text", "aW5qZWN0"),
    ];

    for (const frame of invalidFrames) {
      alice.ws.send(frame);
    }

    const sentinel = makeEnvelope("room-val", "alice", "text", "dmFsaWQtc2VudGluZWw=");
    alice.ws.send(sentinel);

    const received = await bob.waitForMessage((m) => m.includes("dmFsaWQtc2VudGluZWw="));
    expect(received).toBe(sentinel);
    expect(bob.messages).toHaveLength(0);
    // Drain Alice's presence frame from joining "other-room".
    await alice.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"other-room"'),
    );
  });

  it("broadcasts presence updates with canonical usernames on join and leave", async () => {
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "Alice");
    const { client: bob } = await spawnAuthenticatedClient(port, "Bob");

    alice.ws.send(makeEnvelope("room-pres", "alice", "hello"));
    const join1 = JSON.parse(await alice.waitForMessage((m) => m.includes('"presence"')));
    expect(join1).toEqual({
      control: "presence",
      roomId: "room-pres",
      users: ["alice"],
    });

    bob.ws.send(makeEnvelope("room-pres", "bob", "hello"));
    const join2Alice = JSON.parse(await alice.waitForMessage((m) => m.includes('"presence"')));
    const join2Bob = JSON.parse(await bob.waitForMessage((m) => m.includes('"presence"')));
    expect(join2Alice).toEqual({
      control: "presence",
      roomId: "room-pres",
      users: ["alice", "bob"],
    });
    expect(join2Bob).toEqual({
      control: "presence",
      roomId: "room-pres",
      users: ["alice", "bob"],
    });

    bob.ws.close();
    const afterLeave = JSON.parse(await alice.waitForMessage((m) => m.includes('"presence"')));
    expect(afterLeave).toEqual({
      control: "presence",
      roomId: "room-pres",
      users: ["alice"],
    });
  });

  it("forwards valid frames byte-identical to what was sent without inspecting payload fields", async () => {
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "alice");
    const { client: bob } = await spawnAuthenticatedClient(port, "bob");

    alice.ws.send(makeEnvelope("room-raw", "alice", "hello"));
    await alice.waitForMessage((m) => m.includes('"presence"'));
    bob.ws.send(makeEnvelope("room-raw", "bob", "hello"));
    await bob.waitForMessage((m) => m.includes('"presence"'));
    await alice.waitForMessage((m) => m.includes('"from":"bob"'));
    await alice.waitForMessage((m) => m.includes('"presence"'));

    const rawFrame =
      '{ "sig" : "opaque-sig", "ct": "opaque+cipher/text==", "iv":"1234", "wrappedKeys": {"bob":"key"}, "from":"alice", "roomId":"room-raw", "type":"text", "v":1, "pad":"AAAA" }';

    alice.ws.send(rawFrame);
    const received = await bob.waitForMessage((m) => m.includes("opaque+cipher/text=="));
    expect(received).toBe(rawFrame);
  });

  it("closes unauthenticated sockets after timeout and drops frames sent before auth", async () => {
    expect(DEFAULT_AUTH_TIMEOUT_MS).toBe(5000);
    const port = await setupServer({ authTimeoutMs: 80 });
    const { client: alice } = await spawnAuthenticatedClient(port, "alice");
    alice.ws.send(makeEnvelope("room-unauth", "alice", "hello"));
    await alice.waitForMessage((m) => m.includes('"presence"'));

    const unauth = await spawnClient(port);
    // Attempt to relay before sending auth frame — must be dropped silently.
    unauth.ws.send(makeEnvelope("room-unauth", "alice", "text", "dW5hdXRo"));
    unauth.ws.send(makeEnvelope("room-unauth", "mallory", "hello"));

    await unauth.waitForClose();
    await new Promise((r) => setTimeout(r, 40));
    expect(alice.messages.some((m) => m.includes("dW5hdXRo"))).toBe(false);
    expect(alice.messages.some((m) => m.includes("mallory"))).toBe(false);
  });

  it("rejects invalid auth tokens with auth-failed and closes", async () => {
    const port = await setupServer();
    const client = await spawnClient(port);
    client.ws.send(JSON.stringify({ control: "auth", token: "bogus-token" }));
    const err = JSON.parse(await client.waitForMessage());
    expect(err).toEqual({ control: "error", reason: "auth-failed" });
    await client.waitForClose();
  });

  it("replaces and closes an older socket when the same account authenticates a second socket", async () => {
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "alice");
    const { client: bob1, token: bobToken } = await spawnAuthenticatedClient(port, "bob");

    alice.ws.send(makeEnvelope("room-dup", "alice", "hello"));
    await alice.waitForMessage((m) => m.includes('"presence"'));
    bob1.ws.send(makeEnvelope("room-dup", "bob", "hello"));
    await bob1.waitForMessage((m) => m.includes('"presence"'));
    await alice.waitForMessage((m) => m.includes('"from":"bob"'));
    await alice.waitForMessage((m) => m.includes('"presence"'));

    // Second socket for "bob" authenticates using a fresh login token.
    const loginRes = await fetch(`http://127.0.0.1:${port}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "bob",
        loginSecret: makeLoginSecret("bob"),
      }),
    });
    const { token: bobToken2 } = (await loginRes.json()) as { token: string };
    expect(bobToken2).not.toBe(bobToken);

    const bob2 = await spawnClient(port);
    bob2.ws.send(JSON.stringify({ control: "auth", token: bobToken2 }));
    expect(JSON.parse(await bob2.waitForMessage())).toEqual({
      control: "auth-ok",
      username: "bob",
    });

    // Older socket receives `replaced` and closes; Alice sees bob leave presence.
    expect(JSON.parse(await bob1.waitForMessage())).toEqual({
      control: "error",
      reason: "replaced",
    });
    await bob1.waitForClose();

    const alicePresence = JSON.parse(
      await alice.waitForMessage((m) => m.includes('"presence"')),
    );
    expect(alicePresence).toEqual({
      control: "presence",
      roomId: "room-dup",
      users: ["alice"],
    });
  });

  it("allows two participants in a sorted dm room and rejects a third person", async () => {
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "alice");
    const { client: bob } = await spawnAuthenticatedClient(port, "bob");
    const { client: charlie } = await spawnAuthenticatedClient(port, "charlie");

    const dmRoom = "dm:alice:bob";
    alice.ws.send(makeEnvelope(dmRoom, "alice", "hello"));
    await alice.waitForMessage((m) => m.includes('"presence"'));

    bob.ws.send(makeEnvelope(dmRoom, "bob", "hello"));
    await bob.waitForMessage((m) => m.includes('"presence"'));
    await alice.waitForMessage((m) => m.includes('"from":"bob"'));
    await alice.waitForMessage((m) => m.includes('"presence"'));

    // Charlie is not one of the two named DM participants and cannot join or send.
    charlie.ws.send(makeEnvelope(dmRoom, "charlie", "hello"));
    charlie.ws.send(makeEnvelope(dmRoom, "charlie", "text", "aW50cnVkZXI="));

    // Also test unsorted dm roomId is rejected.
    alice.ws.send(makeEnvelope("dm:bob:alice", "alice", "text", "dW5zb3J0ZWQ="));

    const validDmMsg = makeEnvelope(dmRoom, "alice", "text", "ZG0tc2VjcmV0");
    alice.ws.send(validDmMsg);
    const received = await bob.waitForMessage((m) => m.includes("ZG0tc2VjcmV0"));
    expect(received).toBe(validDmMsg);

    await new Promise((r) => setTimeout(r, 50));
    expect(alice.messages.some((m) => m.includes("aW50cnVkZXI="))).toBe(false);
    expect(bob.messages.some((m) => m.includes("aW50cnVkZXI="))).toBe(false);
    expect(bob.messages.some((m) => m.includes("dW5zb3J0ZWQ="))).toBe(false);
    expect(charlie.messages).toHaveLength(0);
  });

  it("never logs passwords, loginSecrets, session tokens, or message ciphertexts", async () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    const port = await setupServer();
    const secretLabel = "super-secret-password-phrase";
    const loginSecret = makeLoginSecret(secretLabel);
    const { client: alice, token } = await spawnAuthenticatedClient(
      port,
      "alice",
      secretLabel,
    );
    const { client: bob } = await spawnAuthenticatedClient(port, "bob");

    const sentinelCiphertext = "U0VOU0lUSVZFX0NJUEhFUlRFWFRfOTk5";
    alice.ws.send(makeEnvelope("room-logs", "alice", "hello"));
    await alice.waitForMessage((m) => m.includes('"presence"'));
    bob.ws.send(makeEnvelope("room-logs", "bob", "hello"));
    await bob.waitForMessage((m) => m.includes('"presence"'));
    await alice.waitForMessage((m) => m.includes('"from":"bob"'));
    await alice.waitForMessage((m) => m.includes('"presence"'));

    alice.ws.send(makeEnvelope("room-logs", "alice", "text", sentinelCiphertext));
    await bob.waitForMessage((m) => m.includes(sentinelCiphertext));

    const allLogs = [
      ...logSpy.mock.calls.flat(),
      ...warnSpy.mock.calls.flat(),
      ...errSpy.mock.calls.flat(),
    ]
      .map(String)
      .join("\n");

    expect(allLogs).not.toContain(loginSecret);
    expect(allLogs).not.toContain(token);
    expect(allLogs).not.toContain(sentinelCiphertext);
  });

  it("allows one socket in several rooms with per-room presence and strict room isolation", async () => {
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "alice");
    const { client: bob } = await spawnAuthenticatedClient(port, "bob");
    const { client: carol } = await spawnAuthenticatedClient(port, "carol");

    // Alice joins dm:alice:bob, dm:alice:carol, and group-1 on a single socket.
    alice.ws.send(makeEnvelope("dm:alice:bob", "alice", "hello"));
    expect(
      JSON.parse(
        await alice.waitForMessage(
          (m) => m.includes('"presence"') && m.includes('"dm:alice:bob"'),
        ),
      ),
    ).toEqual({
      control: "presence",
      roomId: "dm:alice:bob",
      users: ["alice"],
    });

    alice.ws.send(makeEnvelope("dm:alice:carol", "alice", "hello"));
    expect(
      JSON.parse(
        await alice.waitForMessage(
          (m) => m.includes('"presence"') && m.includes('"dm:alice:carol"'),
        ),
      ),
    ).toEqual({
      control: "presence",
      roomId: "dm:alice:carol",
      users: ["alice"],
    });

    alice.ws.send(makeEnvelope("group-1", "alice", "hello"));
    expect(
      JSON.parse(
        await alice.waitForMessage(
          (m) => m.includes('"presence"') && m.includes('"group-1"'),
        ),
      ),
    ).toEqual({
      control: "presence",
      roomId: "group-1",
      users: ["alice"],
    });

    // Bob joins only dm:alice:bob; Carol joins only dm:alice:carol.
    bob.ws.send(makeEnvelope("dm:alice:bob", "bob", "hello"));
    await bob.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"dm:alice:bob"'),
    );
    await alice.waitForMessage(
      (m) => m.includes('"from":"bob"') && m.includes('"dm:alice:bob"'),
    );
    await alice.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"dm:alice:bob"'),
    );

    carol.ws.send(makeEnvelope("dm:alice:carol", "carol", "hello"));
    await carol.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"dm:alice:carol"'),
    );
    await alice.waitForMessage(
      (m) => m.includes('"from":"carol"') && m.includes('"dm:alice:carol"'),
    );
    await alice.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"dm:alice:carol"'),
    );

    // Send frames in each room and verify strict room isolation.
    const msgToBob = makeEnvelope("dm:alice:bob", "alice", "text", "Zm9yLWJvYg==");
    const msgToCarol = makeEnvelope("dm:alice:carol", "alice", "text", "Zm9yLWNhcm9s");
    const msgToGroup = makeEnvelope("group-1", "alice", "text", "Zm9yLWdyb3Vw");

    alice.ws.send(msgToBob);
    alice.ws.send(msgToCarol);
    alice.ws.send(msgToGroup);

    expect(await bob.waitForMessage((m) => m.includes("Zm9yLWJvYg=="))).toBe(msgToBob);
    expect(await carol.waitForMessage((m) => m.includes("Zm9yLWNhcm9s"))).toBe(msgToCarol);

    await new Promise((r) => setTimeout(r, 60));
    expect(bob.messages.some((m) => m.includes("Zm9yLWNhcm9s"))).toBe(false);
    expect(bob.messages.some((m) => m.includes("Zm9yLWdyb3Vw"))).toBe(false);
    expect(carol.messages.some((m) => m.includes("Zm9yLWJvYg=="))).toBe(false);
    expect(carol.messages.some((m) => m.includes("Zm9yLWdyb3Vw"))).toBe(false);
  });

  it("ignores the 41st room join silently while keeping the first 40 rooms working", async () => {
    expect(MAX_ROOMS_PER_SOCKET).toBe(40);
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "alice");
    const { client: bob } = await spawnAuthenticatedClient(port, "bob");

    for (let i = 1; i <= MAX_ROOMS_PER_SOCKET; i += 1) {
      const roomId = `multi-${i}`;
      alice.ws.send(makeEnvelope(roomId, "alice", "hello"));
      await alice.waitForMessage(
        (m) => m.includes('"presence"') && m.includes(`"${roomId}"`),
      );
    }

    // Bob joins room 41 and listens; Alice's 41st join attempt must be ignored.
    bob.ws.send(makeEnvelope("multi-41", "bob", "hello"));
    await bob.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"multi-41"'),
    );

    alice.ws.send(makeEnvelope("multi-41", "alice", "hello"));
    alice.ws.send(makeEnvelope("multi-41", "alice", "text", "NDFzdC1yb29t"));

    // Bob also joins room 1 to verify Alice's earlier rooms still work normally.
    bob.ws.send(makeEnvelope("multi-1", "bob", "hello"));
    await bob.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"multi-1"'),
    );
    await alice.waitForMessage(
      (m) => m.includes('"from":"bob"') && m.includes('"multi-1"'),
    );
    await alice.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"multi-1"'),
    );

    const msgRoom1 = makeEnvelope("multi-1", "alice", "text", "cm9vbS0xLW9r");
    alice.ws.send(msgRoom1);
    expect(await bob.waitForMessage((m) => m.includes("cm9vbS0xLW9r"))).toBe(msgRoom1);

    await new Promise((r) => setTimeout(r, 60));
    expect(bob.messages.some((m) => m.includes("NDFzdC1yb29t"))).toBe(false);
    expect(alice.messages.some((m) => m.includes('"multi-41"'))).toBe(false);
  });

  it("supports control leave for one room without disconnecting other rooms, and cleans up all rooms on disconnect", async () => {
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "alice");
    const { client: bob } = await spawnAuthenticatedClient(port, "bob");

    for (const roomId of ["room-a", "room-b"]) {
      alice.ws.send(makeEnvelope(roomId, "alice", "hello"));
      await alice.waitForMessage(
        (m) => m.includes('"presence"') && m.includes(`"${roomId}"`),
      );
      bob.ws.send(makeEnvelope(roomId, "bob", "hello"));
      await bob.waitForMessage(
        (m) => m.includes('"presence"') && m.includes(`"${roomId}"`),
      );
      await alice.waitForMessage(
        (m) => m.includes('"from":"bob"') && m.includes(`"${roomId}"`),
      );
      await alice.waitForMessage(
        (m) => m.includes('"presence"') && m.includes(`"${roomId}"`),
      );
    }

    // Alice leaves room-a only.
    alice.ws.send(JSON.stringify({ control: "leave", roomId: "room-a" }));
    const bobPresenceA = JSON.parse(
      await bob.waitForMessage(
        (m) => m.includes('"presence"') && m.includes('"room-a"'),
      ),
    );
    expect(bobPresenceA).toEqual({
      control: "presence",
      roomId: "room-a",
      users: ["bob"],
    });

    // Frames sent by Bob in room-a no longer reach Alice, but room-b still works.
    bob.ws.send(makeEnvelope("room-a", "bob", "text", "YWZ0ZXItbGVhdmUtYQ=="));
    const msgRoomB = makeEnvelope("room-b", "bob", "text", "c3RpbGwtaW4tYg==");
    bob.ws.send(msgRoomB);
    expect(await alice.waitForMessage((m) => m.includes("c3RpbGwtaW4tYg=="))).toBe(
      msgRoomB,
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(alice.messages.some((m) => m.includes("YWZ0ZXItbGVhdmUtYQ=="))).toBe(false);

    // Disconnecting Alice removes her from room-b and notifies Bob.
    alice.ws.close();
    const bobPresenceB = JSON.parse(
      await bob.waitForMessage(
        (m) => m.includes('"presence"') && m.includes('"room-b"'),
      ),
    );
    expect(bobPresenceB).toEqual({
      control: "presence",
      roomId: "room-b",
      users: ["bob"],
    });
  });

  it("blocks a user from joining a dm room they are not part of even when in other rooms", async () => {
    const port = await setupServer();
    const { client: alice } = await spawnAuthenticatedClient(port, "alice");
    const { client: bob } = await spawnAuthenticatedClient(port, "bob");
    const { client: charlie } = await spawnAuthenticatedClient(port, "charlie");

    charlie.ws.send(makeEnvelope("general", "charlie", "hello"));
    await charlie.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"general"'),
    );

    alice.ws.send(makeEnvelope("dm:alice:bob", "alice", "hello"));
    await alice.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"dm:alice:bob"'),
    );
    bob.ws.send(makeEnvelope("dm:alice:bob", "bob", "hello"));
    await bob.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"dm:alice:bob"'),
    );
    await alice.waitForMessage(
      (m) => m.includes('"from":"bob"') && m.includes('"dm:alice:bob"'),
    );
    await alice.waitForMessage(
      (m) => m.includes('"presence"') && m.includes('"dm:alice:bob"'),
    );

    // Charlie tries to join dm:alice:bob on the same socket.
    charlie.ws.send(makeEnvelope("dm:alice:bob", "charlie", "hello"));
    charlie.ws.send(makeEnvelope("dm:alice:bob", "charlie", "text", "c25vb3A="));

    await new Promise((r) => setTimeout(r, 60));
    expect(alice.messages.some((m) => m.includes("c25vb3A="))).toBe(false);
    expect(bob.messages.some((m) => m.includes("c25vb3A="))).toBe(false);
    expect(charlie.messages.some((m) => m.includes('"dm:alice:bob"'))).toBe(false);
  });
});
