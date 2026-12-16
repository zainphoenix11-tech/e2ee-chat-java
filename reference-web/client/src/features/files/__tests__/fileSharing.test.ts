import { afterEach, describe, expect, it, vi } from "vitest";
import {
  bytesToBase64,
  exportRsaPublicKeySpki,
  exportSigningPublicKeySpki,
  generateRsaKeyPair,
  generateSigningKeyPair,
} from "../../../crypto/index.ts";
import { PeerRegistry } from "../../../state/peerRegistry.ts";
import type { StoredIdentity } from "../../../storage/index.ts";
import {
  FILE_CHUNK_BYTES,
  FILE_CORRUPTED_MESSAGE,
  FILE_TRANSFER_TIMEOUT_MS,
  FileTransferAssembler,
  MAX_FILE_BYTES,
  MAX_FILE_NAME_LENGTH,
  isAllowedImageType,
  prepareFileChunks,
  sanitizeFileName,
  splitBytesIntoChunks,
  validateFileMetadata,
} from "../fileSharing.ts";

function makePatternBytes(length: number, seed: number = 17): Uint8Array {
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    bytes[i] = (i * 31 + seed) & 0xff;
  }
  return bytes;
}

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

describe("features/files/fileSharing", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("rejects empty files and round-trips small, exact-2048-byte, multi-chunk, and 256 KB files", async () => {
    expect(() => splitBytesIntoChunks(new Uint8Array(0))).toThrow(/empty/i);
    await expect(
      prepareFileChunks({
        fileName: "empty.txt",
        mimeType: "text/plain",
        bytes: new Uint8Array(0),
      }),
    ).rejects.toThrow(/empty/i);

    const cases = [
      { name: "note.txt", mime: "text/plain", size: 17, expectedChunks: 1 },
      { name: "Main.java", mime: "", size: FILE_CHUNK_BYTES, expectedChunks: 1 },
      { name: "photo.png", mime: "image/png", size: 5000, expectedChunks: 3 },
      {
        name: "max.pdf",
        mime: "application/pdf",
        size: MAX_FILE_BYTES,
        expectedChunks: 128,
      },
    ];

    for (const testCase of cases) {
      const inputBytes = makePatternBytes(testCase.size, testCase.size % 97);
      const prepared = await prepareFileChunks({
        fileName: testCase.name,
        mimeType: testCase.mime,
        bytes: inputBytes,
      });

      expect(prepared.chunks).toHaveLength(testCase.expectedChunks);
      expect(prepared.sizeBytes).toBe(testCase.size);

      const assembler = new FileTransferAssembler();
      let finalResult = null;
      for (const chunk of prepared.chunks) {
        finalResult = await assembler.ingestChunk(
          { roomId: "dm:alice:bob", from: "alice" },
          chunk,
        );
      }

      expect(finalResult?.status).toBe("complete");
      if (finalResult?.status === "complete") {
        expect(finalResult.fileName).toBe(testCase.name);
        expect(finalResult.sizeBytes).toBe(testCase.size);
        expect(finalResult.sha256).toBe(prepared.sha256);
        expect(finalResult.bytes).toEqual(inputBytes);
      }
      expect(assembler.getActiveTransferCount()).toBe(0);
      assembler.clear();
    }
  });

  it("handles out-of-order and duplicate chunks cleanly", async () => {
    const inputBytes = makePatternBytes(FILE_CHUNK_BYTES * 3 + 123, 5);
    const prepared = await prepareFileChunks({
      fileName: "script.py",
      mimeType: "text/x-python",
      bytes: inputBytes,
    });
    expect(prepared.chunks).toHaveLength(4);

    const assembler = new FileTransferAssembler();
    const ctx = { roomId: "dm:alice:bob", from: "alice" };

    const r1 = await assembler.ingestChunk(ctx, prepared.chunks[2]);
    expect(r1.status).toBe("progress");

    const r2 = await assembler.ingestChunk(ctx, prepared.chunks[0]);
    expect(r2.status).toBe("progress");

    const dup = await assembler.ingestChunk(ctx, prepared.chunks[2]);
    expect(dup.status).toBe("duplicate");
    if (dup.status === "duplicate") {
      expect(dup.receivedChunks).toBe(2);
      expect(dup.totalChunks).toBe(4);
    }

    const r3 = await assembler.ingestChunk(ctx, prepared.chunks[3]);
    expect(r3.status).toBe("progress");

    const r4 = await assembler.ingestChunk(ctx, prepared.chunks[1]);
    expect(r4.status).toBe("complete");
    if (r4.status === "complete") {
      expect(r4.bytes).toEqual(inputBytes);
      expect(r4.sha256).toBe(prepared.sha256);
    }
    assembler.clear();
  });

  it("never completes when a chunk is missing", async () => {
    const inputBytes = makePatternBytes(FILE_CHUNK_BYTES * 2 + 50, 9);
    const prepared = await prepareFileChunks({
      fileName: "clip.webp",
      mimeType: "image/webp",
      bytes: inputBytes,
    });
    expect(prepared.chunks).toHaveLength(3);

    const assembler = new FileTransferAssembler();
    const ctx = { roomId: "dm:alice:bob", from: "alice" };

    const r0 = await assembler.ingestChunk(ctx, prepared.chunks[0]);
    const r2 = await assembler.ingestChunk(ctx, prepared.chunks[2]);

    expect(r0.status).toBe("progress");
    expect(r2.status).toBe("progress");
    expect(assembler.getActiveTransferCount()).toBe(1);
    expect(assembler.hasTransfer("dm:alice:bob", "alice", prepared.fileId)).toBe(
      true,
    );
    assembler.clear();
  });

  it("rejects transfer when recomputed SHA-256 differs from announced hash", async () => {
    const inputBytes = makePatternBytes(3000, 11);
    const prepared = await prepareFileChunks({
      fileName: "anim.gif",
      mimeType: "image/gif",
      bytes: inputBytes,
    });

    // Tamper with chunk 1's bytes without updating announced sha256.
    const tamperedChunk1 = {
      ...prepared.chunks[1],
      dataBase64: bytesToBase64(makePatternBytes(500, 99)),
    };

    const assembler = new FileTransferAssembler();
    const ctx = { roomId: "dm:alice:bob", from: "alice" };

    const r0 = await assembler.ingestChunk(ctx, prepared.chunks[0]);
    expect(r0.status).toBe("progress");

    const r1 = await assembler.ingestChunk(ctx, tamperedChunk1);
    expect(r1.status).toBe("hash-mismatch");
    if (r1.status === "hash-mismatch") {
      expect(r1.message).toBe(FILE_CORRUPTED_MESSAGE);
    }
    expect(assembler.getActiveTransferCount()).toBe(0);
    assembler.clear();
  });

  it("rejects oversized files and disallowed types on both sender and receiver", async () => {
    const oversized = new Uint8Array(MAX_FILE_BYTES + 1);
    await expect(
      prepareFileChunks({
        fileName: "too_big.txt",
        mimeType: "text/plain",
        bytes: oversized,
      }),
    ).rejects.toThrow(/256 KB/i);

    const disallowedExtensions = [
      { name: "payload.exe", mime: "application/x-msdownload" },
      { name: "page.html", mime: "text/html" },
      { name: "vector.svg", mime: "image/svg+xml" },
      { name: "app.js", mime: "application/javascript" },
      { name: "archive.zip", mime: "application/zip" },
      { name: "fake.png", mime: "text/html" },
    ];
    for (const item of disallowedExtensions) {
      const res = validateFileMetadata(item.name, item.mime, 128);
      expect(res.valid).toBe(false);
    }

    expect(isAllowedImageType("vector.svg", "image/svg+xml")).toBe(false);
    expect(isAllowedImageType("photo.jpg", "image/jpeg")).toBe(true);

    // Receiver rejects total > 128 and discards existing transfer if metadata changes.
    const assembler = new FileTransferAssembler();
    const ctx = { roomId: "dm:alice:bob", from: "alice" };
    const overChunks = await assembler.ingestChunk(ctx, {
      fileId: "bad-total",
      fileName: "ok.txt",
      mimeType: "text/plain",
      seq: 0,
      total: 129,
      sha256: "a".repeat(64),
      dataBase64: bytesToBase64(new Uint8Array([1, 2, 3])),
    });
    expect(overChunks.status).toBe("discarded");

    const prepared = await prepareFileChunks({
      fileName: "doc.txt",
      mimeType: "text/plain",
      bytes: makePatternBytes(3000, 3),
    });
    await assembler.ingestChunk(ctx, prepared.chunks[0]);
    expect(assembler.hasTransfer("dm:alice:bob", "alice", prepared.fileId)).toBe(
      true,
    );

    const changedMeta = await assembler.ingestChunk(ctx, {
      ...prepared.chunks[1],
      fileName: "changed.txt",
    });
    expect(changedMeta.status).toBe("discarded");
    expect(assembler.hasTransfer("dm:alice:bob", "alice", prepared.fileId)).toBe(
      false,
    );
    assembler.clear();
  });

  it("sanitizes path-like file names and limits length to 100 characters", () => {
    expect(sanitizeFileName("../../etc/passwd/secret.txt")).toBe("secret.txt");
    expect(sanitizeFileName("C:\\Users\\alice\\Desktop\\Main.java")).toBe(
      "Main.java",
    );
    expect(sanitizeFileName("..\\..\\evil\u202egnp.exe")).toBe("evilgnp.exe");
    expect(sanitizeFileName("../..")).toBe("");

    const longName = `/tmp/nested/${"a".repeat(140)}.png`;
    const sanitizedLong = sanitizeFileName(longName);
    expect(sanitizedLong.length).toBe(MAX_FILE_NAME_LENGTH);
    expect(sanitizedLong.endsWith(".png")).toBe(true);
    expect(sanitizedLong.includes("/")).toBe(false);
  });

  it("discards incomplete transfers after 60 seconds using fake timers", async () => {
    vi.useFakeTimers();
    const expiredNotices: string[] = [];
    const assembler = new FileTransferAssembler({
      onTransferExpired: (notice) => {
        expiredNotices.push(notice.fileId);
      },
    });

    const prepared = await prepareFileChunks({
      fileName: "partial.pdf",
      mimeType: "application/pdf",
      bytes: makePatternBytes(FILE_CHUNK_BYTES * 2 + 10, 7),
    });

    const ctx = { roomId: "dm:alice:bob", from: "alice" };
    const r0 = await assembler.ingestChunk(ctx, prepared.chunks[0]);
    expect(r0.status).toBe("progress");
    expect(assembler.getActiveTransferCount()).toBe(1);

    vi.advanceTimersByTime(FILE_TRANSFER_TIMEOUT_MS - 1);
    expect(assembler.getActiveTransferCount()).toBe(1);
    expect(expiredNotices).toHaveLength(0);

    vi.advanceTimersByTime(1);
    expect(assembler.getActiveTransferCount()).toBe(0);
    expect(expiredNotices).toEqual([prepared.fileId]);
    assembler.clear();
  });

  it("hybrid-encrypts and authenticates file-chunk envelopes via PeerRegistry", async () => {
    const [aliceId, bobId] = await Promise.all([
      createTestIdentity(),
      createTestIdentity(),
    ]);
    const roomId = "dm:alice:bob";

    const aliceRegistry = await PeerRegistry.fromIdentity({
      userId: "alice",
      identity: aliceId,
    });
    const bobRegistry = await PeerRegistry.fromIdentity({
      userId: "bob",
      identity: bobId,
    });

    const aliceHello = await aliceRegistry.createHelloEnvelope(roomId);
    const bobHello = await bobRegistry.createHelloEnvelope(roomId);
    await bobRegistry.handleIncomingEnvelope(aliceHello, roomId);
    await aliceRegistry.handleIncomingEnvelope(bobHello, roomId);

    const fileBytes = makePatternBytes(FILE_CHUNK_BYTES + 256, 42);
    const prepared = await prepareFileChunks({
      fileName: "C:\\temp\\avatar.png",
      mimeType: "image/png",
      bytes: fileBytes,
    });
    expect(prepared.fileName).toBe("avatar.png");
    expect(prepared.chunks).toHaveLength(2);

    const env0 = await aliceRegistry.encryptFileChunkEnvelope(
      roomId,
      "bob",
      prepared.chunks[0],
    );
    const env1 = await aliceRegistry.encryptFileChunkEnvelope(
      roomId,
      "bob",
      prepared.chunks[1],
    );

    // Fresh AES key + IV per envelope.
    expect(env0.type).toBe("file-chunk");
    expect(env0.iv).not.toBe(env1.iv);
    expect(env0.wrappedKeys.bob).not.toBe(env1.wrappedKeys.bob);

    // Tampered envelope signature must be dropped before decryption.
    const tampered = { ...env0, roomId: "dm:alice:eve" };
    const dropped = await bobRegistry.handleIncomingEnvelope(tampered);
    expect(dropped.action).toBe("dropped");

    const assembler = new FileTransferAssembler();
    const res0 = await bobRegistry.handleIncomingEnvelope(env0, roomId);
    const res1 = await bobRegistry.handleIncomingEnvelope(env1, roomId);
    expect(res0.action).toBe("file-chunk");
    expect(res1.action).toBe("file-chunk");

    if (res0.action === "file-chunk" && res1.action === "file-chunk") {
      const p0 = await assembler.ingestChunk(
        { roomId, from: res0.from },
        res0.chunk,
      );
      const p1 = await assembler.ingestChunk(
        { roomId, from: res1.from },
        res1.chunk,
      );
      expect(p0.status).toBe("progress");
      expect(p1.status).toBe("complete");
      if (p1.status === "complete") {
        expect(p1.bytes).toEqual(fileBytes);
        expect(p1.fileName).toBe("avatar.png");
      }
    }
    assembler.clear();
  });
});
