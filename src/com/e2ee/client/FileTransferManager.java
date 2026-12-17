package com.e2ee.client;

import com.e2ee.common.FileTransferProtocol;
import com.e2ee.crypto.Aes;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * Stateful outgoing file chunker and incoming chunk reassembler with out-of-order/duplicate
 * handling, 60-second transfer timeout, and constant-time SHA-256 verification (Spec 3.2).
 *
 * <p>File contents remain in memory only and are never persisted to chat history.
 */
public final class FileTransferManager {

    public static final String CORRUPTED_MESSAGE = "File corrupted or tampered, discarded";
    private static final int MAX_DISCARDED_KEYS = 1000;
    private static final SecureRandom RANDOM = new SecureRandom();

    public record PreparedTransfer(
            String fileId,
            String fileName,
            long sizeBytes,
            String sha256,
            boolean isImage,
            List<FileTransferProtocol.FileChunk> chunks) {
    }

    public enum IngestStatus {
        PROGRESS,
        DUPLICATE,
        COMPLETE,
        HASH_MISMATCH,
        DISCARDED
    }

    public record IngestResult(
            IngestStatus status,
            String key,
            String fileId,
            String fileName,
            int receivedChunks,
            int totalChunks,
            long receivedBytes,
            String sha256,
            boolean isImage,
            byte[] fileBytes,
            String message) {
    }

    public record ExpiredTransfer(
            String key,
            String roomId,
            String from,
            String fileId,
            String fileName) {
    }

    private static final class PendingTransfer {
        final String key;
        final String roomId;
        final String from;
        final String fileId;
        final String fileName;
        final int total;
        final String sha256;
        final boolean isImage;
        final long startedAt;
        final Map<Integer, byte[]> chunks = new HashMap<>();
        long receivedBytes;

        PendingTransfer(
                String key,
                String roomId,
                String from,
                String fileId,
                String fileName,
                int total,
                String sha256,
                long startedAt) {
            this.key = key;
            this.roomId = roomId;
            this.from = from;
            this.fileId = fileId;
            this.fileName = fileName;
            this.total = total;
            this.sha256 = sha256;
            this.isImage = FileTransferProtocol.isImageFileName(fileName);
            this.startedAt = startedAt;
        }

        void wipeChunks() {
            for (byte[] chunk : chunks.values()) {
                Aes.zero(chunk);
            }
            chunks.clear();
        }
    }

    private final long timeoutMs;
    private final LongSupplier clock;
    private final Map<String, PendingTransfer> activeTransfers = new HashMap<>();
    private final Set<String> discardedKeys = new LinkedHashSet<>();

    public FileTransferManager() {
        this(FileTransferProtocol.TRANSFER_TIMEOUT_MS, System::currentTimeMillis);
    }

    public FileTransferManager(long timeoutMs, LongSupplier clock) {
        if (timeoutMs <= 0L) {
            throw new IllegalArgumentException("timeoutMs must be positive");
        }
        this.timeoutMs = timeoutMs;
        this.clock = clock == null ? System::currentTimeMillis : clock;
    }

    /**
     * Reads, validates, hashes, and splits a file on disk into 32 KiB chunks.
     */
    public static PreparedTransfer prepareOutgoing(Path path) throws IOException {
        if (path == null || !Files.isRegularFile(path)) {
            throw new IOException("Selected path is not a readable file.");
        }
        long size = Files.size(path);
        String name = path.getFileName() != null ? path.getFileName().toString() : "";
        FileTransferProtocol.FileValidation validation =
                FileTransferProtocol.validateFileMetadata(name, size);
        if (!validation.valid()) {
            throw new IllegalArgumentException(validation.error());
        }
        byte[] bytes = Files.readAllBytes(path);
        return prepareOutgoing(validation.fileName(), bytes);
    }

    /**
     * Validates raw bytes and splits them into 32 KiB {@link FileTransferProtocol.FileChunk} parts.
     */
    public static PreparedTransfer prepareOutgoing(String rawFileName, byte[] bytes) {
        long size = bytes == null ? 0L : bytes.length;
        FileTransferProtocol.FileValidation validation =
                FileTransferProtocol.validateFileMetadata(rawFileName, size);
        if (!validation.valid()) {
            throw new IllegalArgumentException(validation.error());
        }
        String sha256 = FileTransferProtocol.sha256Hex(bytes);
        String fileId = randomHexId(16);
        int total = (int) ((bytes.length + (long) FileTransferProtocol.CHUNK_SIZE_BYTES - 1L)
                / FileTransferProtocol.CHUNK_SIZE_BYTES);
        List<FileTransferProtocol.FileChunk> chunks = new ArrayList<>(total);
        for (int seq = 0; seq < total; seq++) {
            int start = seq * FileTransferProtocol.CHUNK_SIZE_BYTES;
            int end = Math.min(start + FileTransferProtocol.CHUNK_SIZE_BYTES, bytes.length);
            byte[] slice = Arrays.copyOfRange(bytes, start, end);
            chunks.add(new FileTransferProtocol.FileChunk(
                    fileId, validation.fileName(), seq, total, sha256, slice));
        }
        return new PreparedTransfer(
                fileId,
                validation.fileName(),
                bytes.length,
                sha256,
                validation.isImage(),
                List.copyOf(chunks));
    }

    public synchronized IngestResult ingestChunk(
            String roomId, String from, FileTransferProtocol.FileChunk chunk) {
        if (roomId == null || roomId.isBlank() || from == null || from.isBlank() || chunk == null) {
            return discarded("", "", "", "Invalid file transfer context.");
        }
        String key = makeKey(roomId, from, chunk.fileId());
        if (discardedKeys.contains(key)) {
            return discarded(key, chunk.fileId(), chunk.fileName(), "Transfer was already discarded.");
        }

        long now = clock.getAsLong();
        PendingTransfer transfer = activeTransfers.get(key);
        if (transfer != null) {
            if (now - transfer.startedAt >= timeoutMs) {
                discardTransfer(key, false);
                return discarded(key, chunk.fileId(), transfer.fileName, "File transfer timed out after 60 s.");
            }
            if (!transfer.fileName.equals(chunk.fileName())
                    || transfer.total != chunk.total()
                    || !transfer.sha256.equals(chunk.sha256())) {
                String oldName = transfer.fileName;
                discardTransfer(key, true);
                return discarded(
                        key,
                        chunk.fileId(),
                        oldName,
                        "File metadata changed between chunks; transfer discarded.");
            }
            if (transfer.chunks.containsKey(chunk.seq())) {
                return new IngestResult(
                        IngestStatus.DUPLICATE,
                        key,
                        chunk.fileId(),
                        transfer.fileName,
                        transfer.chunks.size(),
                        transfer.total,
                        transfer.receivedBytes,
                        transfer.sha256,
                        transfer.isImage,
                        null,
                        null);
            }
        } else {
            transfer = new PendingTransfer(
                    key,
                    roomId,
                    from,
                    chunk.fileId(),
                    chunk.fileName(),
                    chunk.total(),
                    chunk.sha256(),
                    now);
            activeTransfers.put(key, transfer);
        }

        byte[] chunkData = chunk.data();
        if (transfer.receivedBytes + chunkData.length > FileTransferProtocol.MAX_FILE_BYTES) {
            String name = transfer.fileName;
            Aes.zero(chunkData);
            discardTransfer(key, true);
            return discarded(key, chunk.fileId(), name, "File exceeds the 10 MB maximum size limit.");
        }

        transfer.chunks.put(chunk.seq(), chunkData);
        transfer.receivedBytes += chunkData.length;

        if (transfer.chunks.size() < transfer.total) {
            return new IngestResult(
                    IngestStatus.PROGRESS,
                    key,
                    chunk.fileId(),
                    transfer.fileName,
                    transfer.chunks.size(),
                    transfer.total,
                    transfer.receivedBytes,
                    transfer.sha256,
                    transfer.isImage,
                    null,
                    null);
        }

        // All expected chunks arrived; remove pending transfer, reassemble, and verify SHA-256.
        activeTransfers.remove(key);
        int totalBytes = (int) transfer.receivedBytes;
        byte[] assembled = new byte[totalBytes];
        int offset = 0;
        try {
            for (int i = 0; i < transfer.total; i++) {
                byte[] part = transfer.chunks.get(i);
                if (part == null) {
                    return discarded(key, chunk.fileId(), transfer.fileName, "Missing chunk during reassembly.");
                }
                System.arraycopy(part, 0, assembled, offset, part.length);
                offset += part.length;
            }
        } finally {
            transfer.wipeChunks();
        }

        FileTransferProtocol.FileValidation finalCheck =
                FileTransferProtocol.validateFileMetadata(transfer.fileName, assembled.length);
        if (!finalCheck.valid()) {
            Aes.zero(assembled);
            return discarded(key, chunk.fileId(), transfer.fileName, finalCheck.error());
        }

        byte[] actualDigest = FileTransferProtocol.sha256Bytes(assembled);
        byte[] expectedDigest = FileTransferProtocol.hexToBytes(transfer.sha256);
        if (!MessageDigest.isEqual(actualDigest, expectedDigest)) {
            Aes.zero(assembled);
            return new IngestResult(
                    IngestStatus.HASH_MISMATCH,
                    key,
                    chunk.fileId(),
                    transfer.fileName,
                    transfer.total,
                    transfer.total,
                    totalBytes,
                    transfer.sha256,
                    transfer.isImage,
                    null,
                    CORRUPTED_MESSAGE);
        }

        return new IngestResult(
                IngestStatus.COMPLETE,
                key,
                chunk.fileId(),
                finalCheck.fileName(),
                transfer.total,
                transfer.total,
                assembled.length,
                transfer.sha256,
                finalCheck.isImage(),
                assembled,
                null);
    }

    /**
     * Discards any incomplete transfers whose elapsed lifetime reached {@code timeoutMs}.
     */
    public synchronized List<ExpiredTransfer> pruneExpired() {
        long now = clock.getAsLong();
        List<ExpiredTransfer> expired = new ArrayList<>();
        Iterator<Map.Entry<String, PendingTransfer>> it = activeTransfers.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, PendingTransfer> entry = it.next();
            PendingTransfer transfer = entry.getValue();
            if (now - transfer.startedAt >= timeoutMs) {
                transfer.wipeChunks();
                it.remove();
                expired.add(new ExpiredTransfer(
                        transfer.key,
                        transfer.roomId,
                        transfer.from,
                        transfer.fileId,
                        transfer.fileName));
            }
        }
        return expired;
    }

    public synchronized int getActiveTransferCount() {
        return activeTransfers.size();
    }

    public synchronized boolean hasTransfer(String roomId, String from, String fileId) {
        return activeTransfers.containsKey(makeKey(roomId, from, fileId));
    }

    public synchronized void clear() {
        for (PendingTransfer transfer : activeTransfers.values()) {
            transfer.wipeChunks();
        }
        activeTransfers.clear();
        discardedKeys.clear();
    }

    private void discardTransfer(String key, boolean markDiscarded) {
        PendingTransfer existing = activeTransfers.remove(key);
        if (existing != null) {
            existing.wipeChunks();
        }
        if (markDiscarded) {
            discardedKeys.add(key);
            if (discardedKeys.size() > MAX_DISCARDED_KEYS) {
                Iterator<String> it = discardedKeys.iterator();
                if (it.hasNext()) {
                    it.next();
                    it.remove();
                }
            }
        }
    }

    private static String makeKey(String roomId, String from, String fileId) {
        return roomId + "\0" + from + "\0" + fileId;
    }

    private static IngestResult discarded(String key, String fileId, String fileName, String reason) {
        return new IngestResult(
                IngestStatus.DISCARDED,
                key,
                fileId == null ? "" : fileId,
                fileName == null ? "" : fileName,
                0,
                0,
                0L,
                "",
                false,
                null,
                reason);
    }

    private static String randomHexId(int byteCount) {
        byte[] bytes = new byte[byteCount];
        RANDOM.nextBytes(bytes);
        StringBuilder sb = new StringBuilder(byteCount * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
