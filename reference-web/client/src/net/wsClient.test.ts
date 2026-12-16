import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { WireEnvelope } from "./types.ts";
import {
  WsClient,
  type ConnectionStatus,
  type WireTrafficEntry,
} from "./wsClient.ts";

class MockWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  static instances: MockWebSocket[] = [];

  readonly url: string;
  readyState = MockWebSocket.CONNECTING;
  sent: string[] = [];

  onopen: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  send(data: string): void {
    this.sent.push(data);
  }

  close(): void {
    this.readyState = MockWebSocket.CLOSED;
    this.onclose?.();
  }

  simulateOpen(): void {
    this.readyState = MockWebSocket.OPEN;
    this.onopen?.();
  }

  simulateMessage(payload: unknown): void {
    this.onmessage?.({ data: JSON.stringify(payload) });
  }

  simulateDrop(): void {
    this.readyState = MockWebSocket.CLOSED;
    this.onclose?.();
  }
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
}

function makeHello(roomId: string, from: string): WireEnvelope {
  return {
    v: 1,
    type: "hello",
    roomId,
    from,
    ts: 1000,
    iv: "",
    ct: "mock-spki-ct",
    wrappedKeys: {},
    sig: "mock-ecdsa-sig",
  };
}

describe("WsClient", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    MockWebSocket.instances = [];
    vi.stubGlobal("WebSocket", MockWebSocket);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it("authenticates first, waits for auth-ok, then sends the signed hello envelope", async () => {
    const client = new WsClient();
    const statuses: ConnectionStatus[] = [];
    client.onStatus((status) => statuses.push(status));

    client.connect("ws://localhost:8080", "session-token-123");
    client.join("room-1", "alice", () => makeHello("room-1", "alice"));

    const ws = MockWebSocket.instances[0];
    expect(ws.sent).toHaveLength(0);

    ws.simulateOpen();
    expect(ws.sent).toHaveLength(1);
    expect(JSON.parse(ws.sent[0])).toEqual({
      control: "auth",
      token: "session-token-123",
    });
    expect(statuses[statuses.length - 1]).toBe("connecting");

    ws.simulateMessage({ control: "auth-ok", username: "alice" });
    await flushMicrotasks();

    expect(statuses[statuses.length - 1]).toBe("connected");
    expect(ws.sent).toHaveLength(2);

    const hello = JSON.parse(ws.sent[1]) as WireEnvelope;
    expect(hello.v).toBe(1);
    expect(hello.type).toBe("hello");
    expect(hello.roomId).toBe("room-1");
    expect(hello.from).toBe("alice");
  });

  it("dispatches presence updates, incoming WireEnvelopes, and wire traffic logs after auth-ok", () => {
    const client = new WsClient();
    const presenceEvents: Array<{ roomId: string; users: string[] }> = [];
    const envelopes: WireEnvelope[] = [];
    const traffic: WireTrafficEntry[] = [];

    client.onPresence((p) => presenceEvents.push(p));
    client.onEnvelope((e) => envelopes.push(e));
    client.onWireTraffic((entry) => traffic.push(entry));

    client.connect("ws://localhost:8080", "tok");
    const ws = MockWebSocket.instances[0];
    ws.simulateOpen();
    ws.simulateMessage({ control: "auth-ok", username: "alice" });

    ws.simulateMessage({
      control: "presence",
      roomId: "room-1",
      users: ["alice", "bob"],
    });

    const msg: WireEnvelope = {
      v: 1,
      type: "text",
      roomId: "room-1",
      from: "bob",
      ts: 123456,
      iv: "mock-iv",
      ct: "mock-ct",
      wrappedKeys: { alice: "mock-wrapped" },
      sig: "mock-sig",
    };
    ws.simulateMessage(msg);

    const outgoing: WireEnvelope = {
      ...msg,
      from: "alice",
    };
    expect(client.send(outgoing)).toBe(true);

    expect(presenceEvents).toEqual([
      { roomId: "room-1", users: ["alice", "bob"] },
    ]);
    expect(envelopes).toEqual([msg]);
    expect(traffic.map((t) => [t.direction, t.envelope.from])).toEqual([
      ["received", "bob"],
      ["sent", "alice"],
    ]);
  });

  it("reconnects with exponential backoff and re-authenticates with stored token before hello", async () => {
    const client = new WsClient();
    client.connect("ws://localhost:8080", "persistent-token");
    client.join("room-backoff", "alice", () =>
      makeHello("room-backoff", "alice"),
    );

    MockWebSocket.instances[0].simulateOpen();
    MockWebSocket.instances[0].simulateMessage({
      control: "auth-ok",
      username: "alice",
    });
    await flushMicrotasks();
    expect(MockWebSocket.instances[0].sent).toHaveLength(2);

    // Drop #1 -> expect 1s backoff
    MockWebSocket.instances[0].simulateDrop();
    vi.advanceTimersByTime(999);
    expect(MockWebSocket.instances).toHaveLength(1);
    vi.advanceTimersByTime(1);
    expect(MockWebSocket.instances).toHaveLength(2);

    // Drop #2 -> expect 2s backoff
    MockWebSocket.instances[1].simulateDrop();
    vi.advanceTimersByTime(1999);
    expect(MockWebSocket.instances).toHaveLength(2);
    vi.advanceTimersByTime(1);
    expect(MockWebSocket.instances).toHaveLength(3);

    // Drop #3 -> expect 4s backoff
    MockWebSocket.instances[2].simulateDrop();
    vi.advanceTimersByTime(4000);
    expect(MockWebSocket.instances).toHaveLength(4);

    // Drop #4 -> 8s, Drop #5 -> capped at 15s
    MockWebSocket.instances[3].simulateDrop();
    vi.advanceTimersByTime(8000);
    expect(MockWebSocket.instances).toHaveLength(5);

    MockWebSocket.instances[4].simulateDrop();
    vi.advanceTimersByTime(15000);
    expect(MockWebSocket.instances).toHaveLength(6);

    // Once reconnected, it authenticates first and then sends hello after auth-ok
    const reconnectedWs = MockWebSocket.instances[5];
    reconnectedWs.simulateOpen();
    expect(reconnectedWs.sent).toHaveLength(1);
    expect(JSON.parse(reconnectedWs.sent[0])).toEqual({
      control: "auth",
      token: "persistent-token",
    });

    reconnectedWs.simulateMessage({ control: "auth-ok", username: "alice" });
    await flushMicrotasks();
    expect(reconnectedWs.sent).toHaveLength(2);
    const rejoinedHello = JSON.parse(reconnectedWs.sent[1]) as WireEnvelope;
    expect(rejoinedHello.type).toBe("hello");
    expect(rejoinedHello.roomId).toBe("room-backoff");
    expect(rejoinedHello.from).toBe("alice");
  });

  it("stops reconnecting on room-full, auth-failed, and replaced errors", () => {
    for (const reason of ["room-full", "auth-failed", "replaced"] as const) {
      MockWebSocket.instances = [];
      const client = new WsClient();
      const statuses: Array<{ status: ConnectionStatus; detail?: string }> = [];
      client.onStatus((status, detail) => statuses.push({ status, detail }));

      client.connect("ws://localhost:8080", "tok");
      client.join("room-1", "alice", () => makeHello("room-1", "alice"));

      const ws = MockWebSocket.instances[0];
      ws.simulateOpen();
      ws.simulateMessage({ control: "error", reason });
      ws.simulateDrop();

      vi.advanceTimersByTime(30000);
      expect(MockWebSocket.instances).toHaveLength(1);
      expect(statuses[statuses.length - 1]).toEqual({
        status: "error",
        detail: reason,
      });
    }
  });

  it("joins multiple rooms, leaves one with control leave without disconnecting, and rejoins remaining rooms on reconnect", async () => {
    const client = new WsClient();
    client.connect("ws://localhost:8080", "tok");
    client.join("dm:alice:bob", "alice", () =>
      makeHello("dm:alice:bob", "alice"),
    );
    client.join("room-1", "alice", () => makeHello("room-1", "alice"));

    const ws1 = MockWebSocket.instances[0];
    ws1.simulateOpen();
    ws1.simulateMessage({ control: "auth-ok", username: "alice" });
    await flushMicrotasks();

    // auth + 2 join hellos
    expect(ws1.sent).toHaveLength(3);
    const sentRooms = ws1.sent.slice(1).map((s) => JSON.parse(s).roomId);
    expect(sentRooms).toEqual(["dm:alice:bob", "room-1"]);

    // Leave only room-1
    client.leave("room-1");
    expect(ws1.sent).toHaveLength(4);
    expect(JSON.parse(ws1.sent[3])).toEqual({
      control: "leave",
      roomId: "room-1",
    });

    // Drop and reconnect: only dm:alice:bob is rejoined
    ws1.simulateDrop();
    vi.advanceTimersByTime(1000);
    const ws2 = MockWebSocket.instances[1];
    ws2.simulateOpen();
    ws2.simulateMessage({ control: "auth-ok", username: "alice" });
    await flushMicrotasks();

    expect(ws2.sent).toHaveLength(2);
    expect(JSON.parse(ws2.sent[1]).roomId).toBe("dm:alice:bob");
  });
});
