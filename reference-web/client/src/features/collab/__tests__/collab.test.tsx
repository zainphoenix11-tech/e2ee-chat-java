import "fake-indexeddb/auto";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  encryptForRecipients,
  exportRsaPublicKeySpki,
  exportSigningPublicKeySpki,
  generateRsaKeyPair,
  generateSigningKeyPair,
} from "../../../crypto/index.ts";
import { PeerRegistry } from "../../../state/peerRegistry.ts";
import type { StoredIdentity } from "../../../storage/index.ts";
import { CodepadPanel } from "../../codepad/CodepadPanel.tsx";
import {
  applyLocalCodepadEdit,
  MAX_CODEPAD_CONTENT_LENGTH,
  resolveCodepad,
  validateCodepadPayload,
} from "../codepad.ts";
import {
  applyWhiteboardPayload,
  createPeerRateLimiter,
  createStrokeBatcher,
  MAX_WHITEBOARD_POINTS_PER_BATCH,
  MAX_WHITEBOARD_STROKES,
  validateWhiteboardPayload,
  WHITEBOARD_BATCH_INTERVAL_MS,
  type NormalizedPoint,
  type WhiteboardStroke,
  type WhiteboardStrokePayload,
} from "../whiteboard.ts";

async function createTestIdentity(): Promise<StoredIdentity> {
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

describe("features/collab whiteboard & codepad", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("validateWhiteboardPayload accepts valid strokes/clear and clamps coordinates", () => {
    const valid = validateWhiteboardPayload({
      op: "stroke",
      id: "stroke-1",
      color: "#3b82f6",
      width: 5,
      points: [
        [-0.25, 1.4],
        [0.123456, 0.876543],
      ],
    });
    expect(valid).toEqual({
      op: "stroke",
      id: "stroke-1",
      color: "#3b82f6",
      width: 5,
      points: [
        [0, 1],
        [0.1235, 0.8765],
      ],
    });

    expect(validateWhiteboardPayload({ op: "clear" })).toEqual({ op: "clear" });
  });

  it("validateWhiteboardPayload rejects bad colors, widths, point counts, NaN/Infinity, oversized ids, unknown ops, and >16 KB", () => {
    const base = {
      op: "stroke",
      id: "s1",
      color: "#ffffff",
      width: 4,
      points: [[0.5, 0.5]],
    };

    // Bad colors
    expect(validateWhiteboardPayload({ ...base, color: "red" })).toBeNull();
    expect(validateWhiteboardPayload({ ...base, color: "#fff" })).toBeNull();
    expect(validateWhiteboardPayload({ ...base, color: "#12345g" })).toBeNull();
    expect(validateWhiteboardPayload({ ...base, color: "#1234567" })).toBeNull();

    // Bad widths
    expect(validateWhiteboardPayload({ ...base, width: 0 })).toBeNull();
    expect(validateWhiteboardPayload({ ...base, width: 21 })).toBeNull();
    expect(validateWhiteboardPayload({ ...base, width: 2.5 })).toBeNull();
    expect(validateWhiteboardPayload({ ...base, width: "4" })).toBeNull();

    // Bad point counts
    expect(validateWhiteboardPayload({ ...base, points: [] })).toBeNull();
    const tooManyPoints = Array.from({ length: 201 }, () => [0.1, 0.2]);
    expect(
      validateWhiteboardPayload({ ...base, points: tooManyPoints }),
    ).toBeNull();

    // NaN / Infinity
    expect(
      validateWhiteboardPayload({ ...base, points: [[Number.NaN, 0.5]] }),
    ).toBeNull();
    expect(
      validateWhiteboardPayload({ ...base, points: [[0.5, Number.POSITIVE_INFINITY]] }),
    ).toBeNull();
    expect(
      validateWhiteboardPayload({ ...base, points: [[Number.NEGATIVE_INFINITY, 0.5]] }),
    ).toBeNull();

    // Oversized or empty id
    expect(validateWhiteboardPayload({ ...base, id: "" })).toBeNull();
    expect(
      validateWhiteboardPayload({ ...base, id: "a".repeat(41) }),
    ).toBeNull();
    expect(
      validateWhiteboardPayload({ ...base, id: "a".repeat(40) }),
    ).not.toBeNull();

    // Unknown ops
    expect(validateWhiteboardPayload({ op: "undo" })).toBeNull();
    expect(validateWhiteboardPayload({ op: "fill", color: "#ffffff" })).toBeNull();
    expect(validateWhiteboardPayload(null)).toBeNull();

    // >16 KB payload
    const largeId = "s".repeat(30);
    const bigPoints = Array.from({ length: 200 }, () => [0.1234, 0.5678]);
    // 200 points of [0.1234,0.5678] is ~3 KB, so simulate >16 KB via extra field padding
    expect(
      validateWhiteboardPayload({
        ...base,
        id: largeId,
        points: bigPoints,
        extraPadding: "x".repeat(17_000),
      }),
    ).toBeNull();
  });

  it("batcher produces at most 200 points per batch at most every 33 ms and keeps the same stroke id", () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);

    const batches: WhiteboardStrokePayload[] = [];
    const batcher = createStrokeBatcher({
      id: "stroke-batch-1",
      color: "#22c55e",
      width: 6,
      onBatch: (batch) => batches.push(batch),
    });

    for (let i = 0; i < 450; i += 1) {
      const pt: NormalizedPoint = [(i % 100) / 100, 0.5];
      batcher.addPoint(pt);
    }
    batcher.finish();

    expect(batches).toHaveLength(0);

    vi.advanceTimersByTime(WHITEBOARD_BATCH_INTERVAL_MS);
    expect(batches).toHaveLength(1);
    expect(batches[0].points).toHaveLength(MAX_WHITEBOARD_POINTS_PER_BATCH);
    expect(batches[0].id).toBe("stroke-batch-1");

    vi.advanceTimersByTime(WHITEBOARD_BATCH_INTERVAL_MS - 1);
    expect(batches).toHaveLength(1);

    vi.advanceTimersByTime(1);
    expect(batches).toHaveLength(2);
    expect(batches[1].points).toHaveLength(MAX_WHITEBOARD_POINTS_PER_BATCH);
    expect(batches[1].id).toBe("stroke-batch-1");

    vi.advanceTimersByTime(WHITEBOARD_BATCH_INTERVAL_MS);
    expect(batches).toHaveLength(3);
    expect(batches[2].points).toHaveLength(50);
    expect(batches[2].id).toBe("stroke-batch-1");
  });

  it("appends points to existing stroke id and caps board strokes at 2000 (dropping oldest)", () => {
    let strokes: WhiteboardStroke[] = [];
    for (let i = 0; i < MAX_WHITEBOARD_STROKES + 5; i += 1) {
      strokes = applyWhiteboardPayload(strokes, {
        op: "stroke",
        id: `s-${i}`,
        color: "#e6edf3",
        width: 2,
        points: [[0.1, 0.2]],
      });
    }

    expect(strokes).toHaveLength(MAX_WHITEBOARD_STROKES);
    expect(strokes[0].id).toBe("s-5");
    expect(strokes[strokes.length - 1].id).toBe(
      `s-${MAX_WHITEBOARD_STROKES + 4}`,
    );

    // Appending more points with the same id merges into that stroke
    strokes = applyWhiteboardPayload(strokes, {
      op: "stroke",
      id: "s-5",
      color: "#e6edf3",
      width: 2,
      points: [
        [0.3, 0.4],
        [0.5, 0.6],
      ],
    });
    expect(strokes).toHaveLength(MAX_WHITEBOARD_STROKES);
    expect(strokes[0].points).toEqual([
      [0.1, 0.2],
      [0.3, 0.4],
      [0.5, 0.6],
    ]);

    expect(applyWhiteboardPayload(strokes, { op: "clear" })).toEqual([]);
  });

  it("enforces per-sender incoming rate limit of 60 whiteboard messages per second with fake timers", () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);

    const limiter = createPeerRateLimiter(60, 1000);
    for (let i = 0; i < 60; i += 1) {
      expect(limiter.allow("alice")).toBe(true);
    }
    expect(limiter.allow("alice")).toBe(false);
    // Different peer is tracked independently
    expect(limiter.allow("bob")).toBe(true);

    vi.advanceTimersByTime(999);
    expect(limiter.allow("alice")).toBe(false);

    vi.advanceTimersByTime(1);
    expect(limiter.allow("alice")).toBe(true);
  });

  it("resolveCodepad picks higher rev, uses lexicographical tie-break on equal rev, ignores lower rev, rejects >20000 chars, and increments rev on local edits", () => {
    const local = {
      rev: 3,
      content: "const x = 1;",
      language: "JavaScript" as const,
    };

    // Higher rev wins
    const higher = resolveCodepad(
      local,
      { rev: 4, content: "const x = 2;", language: "JavaScript" },
      "alice",
      "bob",
    );
    expect(higher.accepted).toBe(true);
    expect(higher.state.content).toBe("const x = 2;");

    // Equal rev: remoteUser > localUser wins
    const tieWin = resolveCodepad(
      local,
      { rev: 3, content: "remote wins", language: "Text" },
      "charlie",
      "bob",
    );
    expect(tieWin.accepted).toBe(true);
    expect(tieWin.state.content).toBe("remote wins");

    // Equal rev: remoteUser <= localUser keeps local
    const tieLose = resolveCodepad(
      local,
      { rev: 3, content: "remote loses", language: "Text" },
      "alice",
      "bob",
    );
    expect(tieLose.accepted).toBe(false);
    expect(tieLose.state).toEqual(local);

    // Lower rev is ignored
    const lower = resolveCodepad(
      local,
      { rev: 2, content: "stale", language: "Text" },
      "charlie",
      "alice",
    );
    expect(lower.accepted).toBe(false);
    expect(lower.state).toEqual(local);

    // Local edit sets rev = max(local.rev, lastSeenRemoteRev) + 1
    const edited1 = applyLocalCodepadEdit(local, 5, { content: "updated" });
    expect(edited1.rev).toBe(6);
    expect(edited1.content).toBe("updated");

    const edited2 = applyLocalCodepadEdit(edited1, 2, { language: "Python" });
    expect(edited2.rev).toBe(7);
    expect(edited2.language).toBe("Python");

    // Validation rejects >20,000 chars and invalid languages
    expect(
      validateCodepadPayload({
        rev: 1,
        content: "x".repeat(MAX_CODEPAD_CONTENT_LENGTH + 1),
        language: "Text",
      }),
    ).toBeNull();
    expect(
      validateCodepadPayload({
        rev: 1,
        content: "x".repeat(MAX_CODEPAD_CONTENT_LENGTH),
        language: "Java",
      }),
    ).not.toBeNull();
    expect(
      validateCodepadPayload({
        rev: 1,
        content: "print(1)",
        language: "Ruby",
      }),
    ).toBeNull();
  });

  it("whiteboard and codepad envelopes never carry expiresAt, verify signatures/replay, and never persist", async () => {
    const aliceId = await createTestIdentity();
    const bobId = await createTestIdentity();
    const alice = await PeerRegistry.fromIdentity({
      userId: "alice",
      identity: aliceId,
    });
    const bob = await PeerRegistry.fromIdentity({
      userId: "bob",
      identity: bobId,
    });

    await alice.handleIncomingEnvelope(
      await bob.createHelloEnvelope("dm:alice:bob", 1000),
    );
    await bob.handleIncomingEnvelope(
      await alice.createHelloEnvelope("dm:alice:bob", 1000),
    );

    const wbOut = await alice.encryptWhiteboardMessage(
      "dm:alice:bob",
      {
        op: "stroke",
        id: "wb-1",
        color: "#ef4444",
        width: 3,
        points: [[0.1, 0.2]],
      },
      2000,
    );
    expect(wbOut.envelope.type).toBe("whiteboard");
    expect(wbOut.envelope.expiresAt).toBeUndefined();
    expect("expiresAt" in wbOut.envelope).toBe(false);

    const wbIn = await bob.handleIncomingEnvelope(wbOut.envelope);
    expect(wbIn).toEqual({
      action: "whiteboard",
      roomId: "dm:alice:bob",
      from: "alice",
      ts: 2000,
      payload: {
        op: "stroke",
        id: "wb-1",
        color: "#ef4444",
        width: 3,
        points: [[0.1, 0.2]],
      },
    });

    // Replay is dropped
    const wbReplay = await bob.handleIncomingEnvelope(wbOut.envelope);
    expect(wbReplay).toEqual({
      action: "dropped",
      roomId: "dm:alice:bob",
      reason: "replay",
    });

    const cpOut = await alice.encryptCodepadMessage(
      "dm:alice:bob",
      {
        rev: 1,
        content: "System.out.println(42);",
        language: "Java",
      },
      3000,
    );
    expect(cpOut.envelope.type).toBe("codepad");
    expect(cpOut.envelope.expiresAt).toBeUndefined();
    expect("expiresAt" in cpOut.envelope).toBe(false);

    const cpIn = await bob.handleIncomingEnvelope(cpOut.envelope);
    expect(cpIn).toEqual({
      action: "codepad",
      roomId: "dm:alice:bob",
      from: "alice",
      ts: 3000,
      payload: {
        rev: 1,
        content: "System.out.println(42);",
        language: "Java",
      },
    });
    // Envelopes carrying expiresAt are dropped for whiteboard and codepad
    const badWbWithExpiry = await encryptForRecipients(
      { op: "clear" },
      "whiteboard",
      { bob: bobId.rsaKeyPair.publicKey },
      aliceId.ecdsaKeyPair.privateKey,
      {
        roomId: "dm:alice:bob",
        from: "alice",
        ts: 4000,
        expiresAt: 10_000,
      },
    );
    expect(await bob.handleIncomingEnvelope(badWbWithExpiry)).toEqual({
      action: "dropped",
      roomId: "dm:alice:bob",
      reason: "decrypt-failed",
    });

    const badCpWithExpiry = await encryptForRecipients(
      { rev: 2, content: "hi", language: "Text" },
      "codepad",
      { bob: bobId.rsaKeyPair.publicKey },
      aliceId.ecdsaKeyPair.privateKey,
      {
        roomId: "dm:alice:bob",
        from: "alice",
        ts: 4001,
        expiresAt: 10_000,
      },
    );
    expect(await bob.handleIncomingEnvelope(badCpWithExpiry)).toEqual({
      action: "dropped",
      roomId: "dm:alice:bob",
      reason: "decrypt-failed",
    });

    // Oversized >16 KB whiteboard message is dropped
    const oversizedWb = await encryptForRecipients(
      {
        op: "stroke",
        id: "wb-big",
        color: "#ef4444",
        width: 3,
        points: [[0.1, 0.2]],
        junk: "a".repeat(17_000),
      },
      "whiteboard",
      { bob: bobId.rsaKeyPair.publicKey },
      aliceId.ecdsaKeyPair.privateKey,
      {
        roomId: "dm:alice:bob",
        from: "alice",
        ts: 4002,
      },
    );
    expect(await bob.handleIncomingEnvelope(oversizedWb)).toEqual({
      action: "dropped",
      roomId: "dm:alice:bob",
      reason: "decrypt-failed",
    });
  });

  it("CodepadPanel renders XSS-looking text strictly as escaped React text nodes without innerHTML", () => {
    const html = renderToStaticMarkup(
      <CodepadPanel
        roomId="room-1"
        state={{
          rev: 1,
          content: '<img onerror="alert(1)" src=x>',
          language: "Text",
        }}
        lastEditedBy="alice"
        hasConnectedPeers={true}
        onEditContent={() => {}}
        onChangeLanguage={() => {}}
      />,
    );
    expect(html).not.toContain("<img onerror");
    expect(html).toContain("&lt;img");
    expect(html).toContain("Last edited by alice");
  });
});
