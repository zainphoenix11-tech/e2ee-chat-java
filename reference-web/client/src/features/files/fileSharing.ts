import {
  base64ToBytes,
  bytesToBase64,
  randomHexId,
  sha256Hex,
} from "../../crypto/index.ts";

/**
 * Pure zero-knowledge file sharing logic (Spec 3.2).
 *
 * Security & protocol notes:
 * - No React imports and no direct `crypto.subtle` calls (uses `sha256Hex` and
 *   `randomHexId` from `client/src/crypto/`).
 * - Files are capped at 256 KB (262,144 bytes) and restricted to an explicit
 *   allow-list of extensions and matching MIME types on both sender & receiver.
 * - Chunk size is 2,048 bytes -> at most 128 chunks per file.
 * - File bytes stay strictly in session memory and are never written to
 *   encrypted IndexedDB history.
 */

export const MAX_FILE_BYTES = 256 * 1024; // 256 KB
export const FILE_CHUNK_BYTES = 2048;
export const MAX_FILE_CHUNKS = 128; // 256 KB / 2048 bytes
export const MAX_FILE_NAME_LENGTH = 100;
export const FILE_CHUNK_PAUSE_MS = 10;
export const FILE_TRANSFER_TIMEOUT_MS = 60_000;

export const FILE_CORRUPTED_MESSAGE = "File corrupted or tampered, discarded";

interface AllowedTypeRule {
  canonicalMime: string;
  acceptedMimes: readonly string[];
  isImage: boolean;
}

const ALLOWED_EXTENSION_RULES: Record<string, AllowedTypeRule> = {
  ".png": {
    canonicalMime: "image/png",
    acceptedMimes: ["image/png"],
    isImage: true,
  },
  ".jpg": {
    canonicalMime: "image/jpeg",
    acceptedMimes: ["image/jpeg"],
    isImage: true,
  },
  ".jpeg": {
    canonicalMime: "image/jpeg",
    acceptedMimes: ["image/jpeg"],
    isImage: true,
  },
  ".gif": {
    canonicalMime: "image/gif",
    acceptedMimes: ["image/gif"],
    isImage: true,
  },
  ".webp": {
    canonicalMime: "image/webp",
    acceptedMimes: ["image/webp"],
    isImage: true,
  },
  ".pdf": {
    canonicalMime: "application/pdf",
    acceptedMimes: ["application/pdf"],
    isImage: false,
  },
  ".java": {
    canonicalMime: "text/x-java-source",
    acceptedMimes: ["text/x-java-source", "text/x-java", "text/plain"],
    isImage: false,
  },
  ".py": {
    canonicalMime: "text/x-python",
    acceptedMimes: [
      "text/x-python",
      "application/x-python-code",
      "text/plain",
    ],
    isImage: false,
  },
  ".txt": {
    canonicalMime: "text/plain",
    acceptedMimes: ["text/plain"],
    isImage: false,
  },
};

export const FILE_ACCEPT_ATTRIBUTE =
  ".png,.jpg,.jpeg,.gif,.webp,.pdf,.java,.py,.txt,image/png,image/jpeg,image/gif,image/webp,application/pdf,text/plain";

export interface FileChunkPayload {
  fileId: string;
  fileName: string;
  mimeType: string;
  seq: number;
  total: number;
  sha256: string;
  dataBase64: string;
}

export type FileValidationResult =
  | {
      valid: true;
      fileName: string;
      mimeType: string;
      extension: string;
      isImage: boolean;
    }
  | {
      valid: false;
      error: string;
    };

export interface PreparedFileTransfer {
  fileId: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  isImage: boolean;
  chunks: FileChunkPayload[];
}

export type FileIngestResult =
  | {
      status: "progress";
      key: string;
      fileId: string;
      fileName: string;
      mimeType: string;
      receivedChunks: number;
      totalChunks: number;
      receivedBytes: number;
    }
  | {
      status: "duplicate";
      key: string;
      fileId: string;
      fileName: string;
      mimeType: string;
      receivedChunks: number;
      totalChunks: number;
      receivedBytes: number;
    }
  | {
      status: "complete";
      key: string;
      fileId: string;
      fileName: string;
      mimeType: string;
      sizeBytes: number;
      sha256: string;
      isImage: boolean;
      bytes: Uint8Array;
    }
  | {
      status: "hash-mismatch";
      key: string;
      fileId: string;
      fileName: string;
      message: string;
    }
  | {
      status: "discarded";
      key: string;
      fileId: string;
      fileName: string;
      reason: string;
    };

export interface ExpiredTransferNotice {
  key: string;
  roomId: string;
  from: string;
  fileId: string;
  fileName: string;
}

export interface FileTransferAssemblerOptions {
  timeoutMs?: number;
  onTransferExpired?: (notice: ExpiredTransferNotice) => void;
}

interface PendingTransfer {
  key: string;
  roomId: string;
  from: string;
  fileId: string;
  rawFileName: string;
  fileName: string;
  mimeType: string;
  canonicalMime: string;
  isImage: boolean;
  total: number;
  sha256: string;
  chunks: Map<number, Uint8Array>;
  receivedBytes: number;
  startedAt: number;
  timerId: ReturnType<typeof setTimeout> | null;
}

function stripUnsafeNameChars(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (
      code <= 0x1f ||
      code === 0x7f ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069)
    ) {
      continue;
    }
    out += value[i];
  }
  return out;
}

/**
 * Strips any directory path segments (POSIX `/` or Windows `\`), removes
 * control/bidi characters, and enforces the 100-character limit while
 * preserving the file extension when truncating.
 */
export function sanitizeFileName(rawName: string): string {
  if (typeof rawName !== "string") {
    return "";
  }
  // Split on both `/` and `\` so Windows and POSIX paths are stripped alike.
  const segments = rawName.split(/[/\\]+/);
  let base = "";
  for (let i = segments.length - 1; i >= 0; i -= 1) {
    const candidate = stripUnsafeNameChars(segments[i]).trim();
    if (candidate.length > 0) {
      base = candidate;
      break;
    }
  }

  if (!base || base === "." || base === "..") {
    return "";
  }

  if (base.length <= MAX_FILE_NAME_LENGTH) {
    return base;
  }

  const lastDot = base.lastIndexOf(".");
  if (lastDot > 0 && base.length - lastDot <= 16) {
    const ext = base.slice(lastDot);
    const stemMax = MAX_FILE_NAME_LENGTH - ext.length;
    if (stemMax > 0) {
      return `${base.slice(0, stemMax)}${ext}`;
    }
  }
  return base.slice(0, MAX_FILE_NAME_LENGTH);
}

function getLowerExtension(fileName: string): string {
  const dotIdx = fileName.lastIndexOf(".");
  if (dotIdx <= 0 || dotIdx === fileName.length - 1) {
    return "";
  }
  return fileName.slice(dotIdx).toLowerCase();
}

function normalizeMimeType(mimeType: string): string {
  return mimeType.split(";")[0].trim().toLowerCase();
}

/**
 * Validates file name, size (1 B .. 256 KB), and allowed extension/MIME type.
 */
export function validateFileMetadata(
  rawName: string,
  mimeType: string,
  sizeBytes: number,
  options: { requireNonEmptyMime?: boolean } = {},
): FileValidationResult {
  const fileName = sanitizeFileName(rawName);
  if (!fileName) {
    return { valid: false, error: "Invalid file name." };
  }

  if (!Number.isInteger(sizeBytes) || sizeBytes <= 0) {
    return {
      valid: false,
      error: "File is empty (0 bytes) and cannot be sent.",
    };
  }

  if (sizeBytes > MAX_FILE_BYTES) {
    return {
      valid: false,
      error: "File exceeds the 256 KB maximum size limit.",
    };
  }

  const extension = getLowerExtension(fileName);
  const rule = ALLOWED_EXTENSION_RULES[extension];
  if (!rule) {
    return {
      valid: false,
      error:
        "Unsupported file type. Allowed: PNG, JPG, GIF, WEBP, PDF, JAVA, PY, TXT.",
    };
  }

  const normalizedMime =
    typeof mimeType === "string" ? normalizeMimeType(mimeType) : "";
  if (options.requireNonEmptyMime && normalizedMime.length === 0) {
    return { valid: false, error: "Missing file MIME type." };
  }
  if (
    normalizedMime.length > 0 &&
    !rule.acceptedMimes.includes(normalizedMime)
  ) {
    return {
      valid: false,
      error:
        "File MIME type is not allowed or does not match its file extension.",
    };
  }

  return {
    valid: true,
    fileName,
    mimeType: rule.canonicalMime,
    extension,
    isImage: rule.isImage,
  };
}

/**
 * Returns true only for the explicitly allowed previewable raster image types.
 */
export function isAllowedImageType(fileName: string, mimeType: string): boolean {
  const sanitized = sanitizeFileName(fileName);
  const ext = getLowerExtension(sanitized);
  const rule = ALLOWED_EXTENSION_RULES[ext];
  if (!rule || !rule.isImage) {
    return false;
  }
  const normalized = normalizeMimeType(mimeType);
  return rule.acceptedMimes.includes(normalized);
}

/**
 * Splits raw file bytes into fixed-maximum-size chunks (2,048 bytes each).
 * Rejects empty and oversized files.
 */
export function splitBytesIntoChunks(
  bytes: Uint8Array,
  chunkSize: number = FILE_CHUNK_BYTES,
): Uint8Array[] {
  if (bytes.byteLength === 0) {
    throw new Error("File is empty (0 bytes) and cannot be sent.");
  }
  if (bytes.byteLength > MAX_FILE_BYTES) {
    throw new Error("File exceeds the 256 KB maximum size limit.");
  }
  const chunks: Uint8Array[] = [];
  for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
    const end = Math.min(offset + chunkSize, bytes.byteLength);
    chunks.push(bytes.subarray(offset, end));
  }
  return chunks;
}

/**
 * Validates a file, computes its SHA-256 digest via `client/src/crypto/`, and
 * slices it into `"file-chunk"` payloads ready for per-envelope hybrid encryption.
 */
export async function prepareFileChunks(params: {
  fileName: string;
  mimeType: string;
  bytes: Uint8Array;
  fileId?: string;
}): Promise<PreparedFileTransfer> {
  const validation = validateFileMetadata(
    params.fileName,
    params.mimeType,
    params.bytes.byteLength,
  );
  if (!validation.valid) {
    throw new Error(validation.error);
  }

  const sha256 = await sha256Hex(params.bytes);
  const fileId = params.fileId ?? randomHexId(16);
  const rawChunks = splitBytesIntoChunks(params.bytes, FILE_CHUNK_BYTES);
  const total = rawChunks.length;

  const chunks: FileChunkPayload[] = rawChunks.map((chunkBytes, seq) => ({
    fileId,
    fileName: validation.fileName,
    mimeType: validation.mimeType,
    seq,
    total,
    sha256,
    dataBase64: bytesToBase64(chunkBytes),
  }));

  return {
    fileId,
    fileName: validation.fileName,
    mimeType: validation.mimeType,
    sizeBytes: params.bytes.byteLength,
    sha256,
    isImage: validation.isImage,
    chunks,
  };
}

export function formatFileSize(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  return `${(bytes / 1024).toFixed(1)} KB`;
}

/**
 * Stateful receiver-side chunk collector, validator, timeout reaper, and
 * SHA-256 verifier for incoming `"file-chunk"` payloads.
 */
export class FileTransferAssembler {
  private readonly timeoutMs: number;
  private readonly onTransferExpired?: (notice: ExpiredTransferNotice) => void;
  private readonly transfers = new Map<string, PendingTransfer>();
  private readonly discardedKeys = new Set<string>();

  constructor(options: FileTransferAssemblerOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? FILE_TRANSFER_TIMEOUT_MS;
    this.onTransferExpired = options.onTransferExpired;
  }

  getActiveTransferCount(): number {
    return this.transfers.size;
  }

  hasTransfer(roomId: string, from: string, fileId: string): boolean {
    return this.transfers.has(this.makeKey(roomId, from, fileId));
  }

  private makeKey(roomId: string, from: string, fileId: string): string {
    return `${roomId}:${from}:${fileId}`;
  }

  private discardTransfer(key: string, markDiscarded: boolean): void {
    const existing = this.transfers.get(key);
    if (existing) {
      if (existing.timerId !== null) {
        globalThis.clearTimeout(existing.timerId);
      }
      existing.chunks.clear();
      this.transfers.delete(key);
    }
    if (markDiscarded) {
      this.discardedKeys.add(key);
      if (this.discardedKeys.size > 1000) {
        const oldest = this.discardedKeys.values().next().value;
        if (oldest !== undefined) {
          this.discardedKeys.delete(oldest);
        }
      }
    }
  }

  /**
   * Discards any incomplete transfers whose elapsed lifetime reached `timeoutMs`.
   */
  pruneExpired(now: number = Date.now()): ExpiredTransferNotice[] {
    const expired: ExpiredTransferNotice[] = [];
    for (const [key, transfer] of this.transfers.entries()) {
      if (now - transfer.startedAt >= this.timeoutMs) {
        this.discardTransfer(key, false);
        expired.push({
          key,
          roomId: transfer.roomId,
          from: transfer.from,
          fileId: transfer.fileId,
          fileName: transfer.fileName,
        });
      }
    }
    return expired;
  }

  clear(): void {
    for (const transfer of this.transfers.values()) {
      if (transfer.timerId !== null) {
        globalThis.clearTimeout(transfer.timerId);
      }
      transfer.chunks.clear();
    }
    this.transfers.clear();
    this.discardedKeys.clear();
  }

  async ingestChunk(
    context: { roomId: string; from: string },
    rawPayload: unknown,
  ): Promise<FileIngestResult> {
    if (
      typeof rawPayload !== "object" ||
      rawPayload === null ||
      Array.isArray(rawPayload)
    ) {
      return {
        status: "discarded",
        key: `${context.roomId}:${context.from}:unknown`,
        fileId: "",
        fileName: "",
        reason: "Malformed file chunk payload.",
      };
    }

    const payload = rawPayload as Partial<FileChunkPayload>;
    const fileId = typeof payload.fileId === "string" ? payload.fileId.trim() : "";
    if (!fileId || fileId.length > 128) {
      return {
        status: "discarded",
        key: `${context.roomId}:${context.from}:invalid`,
        fileId: "",
        fileName: "",
        reason: "Missing or invalid fileId.",
      };
    }

    const key = this.makeKey(context.roomId, context.from, fileId);
    const sanitizedName =
      typeof payload.fileName === "string"
        ? sanitizeFileName(payload.fileName)
        : "";

    if (this.discardedKeys.has(key)) {
      return {
        status: "discarded",
        key,
        fileId,
        fileName: sanitizedName,
        reason: "Transfer was already discarded.",
      };
    }

    if (
      typeof payload.total !== "number" ||
      !Number.isInteger(payload.total) ||
      payload.total < 1 ||
      payload.total > MAX_FILE_CHUNKS
    ) {
      this.discardTransfer(key, true);
      return {
        status: "discarded",
        key,
        fileId,
        fileName: sanitizedName,
        reason: `File chunk total exceeds limit (max ${MAX_FILE_CHUNKS}).`,
      };
    }

    if (
      typeof payload.seq !== "number" ||
      !Number.isInteger(payload.seq) ||
      payload.seq < 0 ||
      payload.seq >= payload.total
    ) {
      this.discardTransfer(key, true);
      return {
        status: "discarded",
        key,
        fileId,
        fileName: sanitizedName,
        reason: "Invalid file chunk sequence number.",
      };
    }

    if (
      typeof payload.sha256 !== "string" ||
      !/^[0-9a-fA-F]{64}$/.test(payload.sha256)
    ) {
      this.discardTransfer(key, true);
      return {
        status: "discarded",
        key,
        fileId,
        fileName: sanitizedName,
        reason: "Invalid file SHA-256 digest.",
      };
    }
    const normalizedSha256 = payload.sha256.toLowerCase();

    if (
      typeof payload.dataBase64 !== "string" ||
      payload.dataBase64.length === 0
    ) {
      this.discardTransfer(key, true);
      return {
        status: "discarded",
        key,
        fileId,
        fileName: sanitizedName,
        reason: "Empty file chunk data.",
      };
    }

    let chunkBytes: Uint8Array;
    try {
      chunkBytes = base64ToBytes(payload.dataBase64);
    } catch {
      this.discardTransfer(key, true);
      return {
        status: "discarded",
        key,
        fileId,
        fileName: sanitizedName,
        reason: "Invalid Base64 in file chunk.",
      };
    }

    if (
      chunkBytes.byteLength === 0 ||
      chunkBytes.byteLength > FILE_CHUNK_BYTES
    ) {
      this.discardTransfer(key, true);
      return {
        status: "discarded",
        key,
        fileId,
        fileName: sanitizedName,
        reason: "File chunk size out of bounds.",
      };
    }

    const rawMime = typeof payload.mimeType === "string" ? payload.mimeType : "";
    const normalizedMime = normalizeMimeType(rawMime);
    const typeValidation = validateFileMetadata(
      sanitizedName,
      normalizedMime,
      chunkBytes.byteLength,
      { requireNonEmptyMime: true },
    );
    if (!typeValidation.valid) {
      this.discardTransfer(key, true);
      return {
        status: "discarded",
        key,
        fileId,
        fileName: sanitizedName,
        reason: typeValidation.error,
      };
    }

    let transfer = this.transfers.get(key);
    if (transfer) {
      if (
        transfer.rawFileName !== payload.fileName ||
        transfer.fileName !== typeValidation.fileName ||
        transfer.mimeType !== normalizedMime ||
        transfer.total !== payload.total ||
        transfer.sha256 !== normalizedSha256
      ) {
        const displayFileName = transfer.fileName;
        this.discardTransfer(key, true);
        return {
          status: "discarded",
          key,
          fileId,
          fileName: displayFileName,
          reason: "File metadata changed between chunks; transfer discarded.",
        };
      }

      if (transfer.chunks.has(payload.seq)) {
        return {
          status: "duplicate",
          key,
          fileId,
          fileName: transfer.fileName,
          mimeType: transfer.canonicalMime,
          receivedChunks: transfer.chunks.size,
          totalChunks: transfer.total,
          receivedBytes: transfer.receivedBytes,
        };
      }
    } else {
      const startedAt = Date.now();
      const timerId = globalThis.setTimeout(() => {
        const timedOut = this.transfers.get(key);
        if (!timedOut) {
          return;
        }
        this.discardTransfer(key, false);
        this.onTransferExpired?.({
          key,
          roomId: timedOut.roomId,
          from: timedOut.from,
          fileId: timedOut.fileId,
          fileName: timedOut.fileName,
        });
      }, this.timeoutMs);

      transfer = {
        key,
        roomId: context.roomId,
        from: context.from,
        fileId,
        rawFileName: payload.fileName as string,
        fileName: typeValidation.fileName,
        mimeType: normalizedMime,
        canonicalMime: typeValidation.mimeType,
        isImage: typeValidation.isImage,
        total: payload.total,
        sha256: normalizedSha256,
        chunks: new Map(),
        receivedBytes: 0,
        startedAt,
        timerId,
      };
      this.transfers.set(key, transfer);
    }

    if (transfer.receivedBytes + chunkBytes.byteLength > MAX_FILE_BYTES) {
      const displayFileName = transfer.fileName;
      this.discardTransfer(key, true);
      return {
        status: "discarded",
        key,
        fileId,
        fileName: displayFileName,
        reason: "File exceeds the 256 KB maximum size limit.",
      };
    }

    transfer.chunks.set(payload.seq, chunkBytes);
    transfer.receivedBytes += chunkBytes.byteLength;

    if (transfer.chunks.size < transfer.total) {
      return {
        status: "progress",
        key,
        fileId,
        fileName: transfer.fileName,
        mimeType: transfer.canonicalMime,
        receivedChunks: transfer.chunks.size,
        totalChunks: transfer.total,
        receivedBytes: transfer.receivedBytes,
      };
    }

    // All chunks collected: remove active entry & timer, reassemble, verify SHA-256.
    const snapshot = transfer;
    if (snapshot.timerId !== null) {
      globalThis.clearTimeout(snapshot.timerId);
      snapshot.timerId = null;
    }
    this.transfers.delete(key);

    const assembled = new Uint8Array(snapshot.receivedBytes);
    let offset = 0;
    try {
      for (let i = 0; i < snapshot.total; i += 1) {
        const part = snapshot.chunks.get(i);
        if (!part) {
          return {
            status: "discarded",
            key,
            fileId,
            fileName: snapshot.fileName,
            reason: "Missing chunk during reassembly.",
          };
        }
        assembled.set(part, offset);
        offset += part.byteLength;
      }
    } finally {
      snapshot.chunks.clear();
    }

    const finalValidation = validateFileMetadata(
      snapshot.fileName,
      snapshot.mimeType,
      assembled.byteLength,
      { requireNonEmptyMime: true },
    );
    if (!finalValidation.valid) {
      return {
        status: "discarded",
        key,
        fileId,
        fileName: snapshot.fileName,
        reason: finalValidation.error,
      };
    }

    const actualSha256 = await sha256Hex(assembled);
    if (actualSha256 !== snapshot.sha256) {
      return {
        status: "hash-mismatch",
        key,
        fileId,
        fileName: snapshot.fileName,
        message: FILE_CORRUPTED_MESSAGE,
      };
    }

    return {
      status: "complete",
      key,
      fileId,
      fileName: finalValidation.fileName,
      mimeType: finalValidation.mimeType,
      sizeBytes: assembled.byteLength,
      sha256: actualSha256,
      isImage: finalValidation.isImage,
      bytes: assembled,
    };
  }
}
