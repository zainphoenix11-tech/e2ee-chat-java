package com.e2ee.server;

import com.e2ee.common.Envelope;
import com.e2ee.common.FrameIO;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.LongSupplier;
import java.util.stream.Stream;

/**
 * Bounded server-side queue for offline direct-chat ({@code dm:<a>:<b>}) recipients.
 *
 * <p>Enforces:
 * <ul>
 *   <li>Only {@code text}, {@code file-chunk}, and {@code key-share} envelopes are queued.</li>
 *   <li>At most {@value #MAX_ENVELOPES_PER_RECIPIENT} envelopes and
 *       {@value #MAX_BYTES_PER_RECIPIENT} bytes (2 MiB) per recipient.</li>
 *   <li>At most {@value #MAX_ENVELOPES_PER_PAIR} envelopes per sender-recipient pair.</li>
 *   <li>7-day ({@value #DEFAULT_EXPIRY_MS} ms) TTL expiry.</li>
 *   <li>Items remain stored until the authenticated recipient explicitly sends {@code MAILBOX_ACK}.</li>
 * </ul>
 *
 * <p><strong>Server-visible metadata:</strong> To route, bound, and expire queued frames while
 * preserving the blind-relay rule, the server can observe the sender username, recipient username,
 * DM room ID, envelope type, frame byte size, queue timestamp, expiry timestamp, and queue depth.
 * The server never inspects {@code iv}, {@code ct}, {@code wrappedKeys}, {@code sig}, or {@code pad},
 * and stores only the opaque encrypted frame bytes.
 */
public final class OfflineMailboxStore {

    public static final int MAX_ENVELOPES_PER_RECIPIENT = 200;
    public static final int MAX_BYTES_PER_RECIPIENT = 2 * 1024 * 1024; // 2 MiB
    public static final int MAX_ENVELOPES_PER_PAIR = 100;
    public static final long DEFAULT_EXPIRY_MS = 7L * 24L * 60L * 60L * 1000L; // 7 days
    public static final Set<String> ALLOWED_MAILBOX_TYPES =
            Set.of("text", "file-chunk", "key-share");

    private static final int FILE_MAGIC = 0x45324D42; // "E2MB"
    private static final int FILE_VERSION = 1;

    public record MailboxItem(
            String id,
            String sender,
            String recipient,
            String roomId,
            String type,
            long enqueuedAtMs,
            long expiresAtMs,
            byte[] rawPayload) {

        public MailboxItem {
            rawPayload = rawPayload == null ? new byte[0] : rawPayload.clone();
        }

        @Override
        public byte[] rawPayload() {
            return rawPayload.clone();
        }
    }

    public enum EnqueueStatus {
        QUEUED,
        UNSUPPORTED_TYPE,
        INVALID_DM,
        RECIPIENT_COUNT_LIMIT,
        RECIPIENT_BYTES_LIMIT,
        PAIR_COUNT_LIMIT
    }

    public record EnqueueResult(EnqueueStatus status, MailboxItem item) {
    }

    private static final class RecipientQueue {
        final List<MailboxItem> items = new ArrayList<>();
        long totalBytes;
    }

    private final Path mailboxDir;
    private final LongSupplier clock;
    private final long expiryMs;
    private final Map<String, RecipientQueue> queuesByRecipient = new LinkedHashMap<>();

    public OfflineMailboxStore(Path dataDir) throws IOException {
        this(dataDir, System::currentTimeMillis, DEFAULT_EXPIRY_MS);
    }

    public OfflineMailboxStore(Path dataDir, LongSupplier clock, long expiryMs) throws IOException {
        if (expiryMs <= 0L) {
            throw new IllegalArgumentException("Mailbox expiryMs must be positive");
        }
        this.mailboxDir = dataDir == null ? null : dataDir.resolve("mailbox");
        this.clock = clock == null ? System::currentTimeMillis : clock;
        this.expiryMs = expiryMs;
        if (this.mailboxDir != null) {
            loadFromDisk();
        }
    }

    public static boolean isEligibleType(String type) {
        return type != null && ALLOWED_MAILBOX_TYPES.contains(type);
    }

    public synchronized EnqueueResult enqueue(
            String sender, String recipient, String roomId, String type, byte[] rawPayload)
            throws IOException {
        if (!isEligibleType(type)) {
            return new EnqueueResult(EnqueueStatus.UNSUPPORTED_TYPE, null);
        }
        if (!AccountStore.isValidUsername(sender)
                || !AccountStore.isValidUsername(recipient)
                || rawPayload == null
                || rawPayload.length == 0
                || rawPayload.length > FrameIO.MAX_FRAME_BYTES
                || rawPayload[0] != FrameIO.FRAME_ENVELOPE) {
            return new EnqueueResult(EnqueueStatus.INVALID_DM, null);
        }
        String canonicalSender = AccountStore.canonicalUsername(sender);
        String canonicalRecipient = AccountStore.canonicalUsername(recipient);
        if (canonicalSender.equals(canonicalRecipient)) {
            return new EnqueueResult(EnqueueStatus.INVALID_DM, null);
        }
        String expectedRoom = Envelope.getDmRoomId(canonicalSender, canonicalRecipient);
        if (!expectedRoom.equals(roomId)) {
            return new EnqueueResult(EnqueueStatus.INVALID_DM, null);
        }

        long nowMs = clock.getAsLong();
        pruneRecipientLocked(canonicalRecipient, nowMs);

        RecipientQueue queue = queuesByRecipient.get(canonicalRecipient);
        if (queue != null) {
            if (queue.items.size() >= MAX_ENVELOPES_PER_RECIPIENT) {
                return new EnqueueResult(EnqueueStatus.RECIPIENT_COUNT_LIMIT, null);
            }
            if (queue.totalBytes + rawPayload.length > MAX_BYTES_PER_RECIPIENT) {
                return new EnqueueResult(EnqueueStatus.RECIPIENT_BYTES_LIMIT, null);
            }
            int pairCount = 0;
            for (MailboxItem existing : queue.items) {
                if (existing.sender().equals(canonicalSender)) {
                    pairCount++;
                }
            }
            if (pairCount >= MAX_ENVELOPES_PER_PAIR) {
                return new EnqueueResult(EnqueueStatus.PAIR_COUNT_LIMIT, null);
            }
        } else {
            queue = new RecipientQueue();
            queuesByRecipient.put(canonicalRecipient, queue);
        }

        MailboxItem item = new MailboxItem(
                UUID.randomUUID().toString(),
                canonicalSender,
                canonicalRecipient,
                roomId,
                type,
                nowMs,
                nowMs + expiryMs,
                rawPayload);
        queue.items.add(item);
        queue.totalBytes += rawPayload.length;
        flushRecipientLocked(canonicalRecipient, queue);
        return new EnqueueResult(EnqueueStatus.QUEUED, item);
    }

    /**
     * Returns all non-expired queued items for {@code recipient} in FIFO order WITHOUT deleting them.
     */
    public synchronized List<MailboxItem> getPendingForRecipient(String recipient) throws IOException {
        if (!AccountStore.isValidUsername(recipient)) {
            return List.of();
        }
        String canonical = AccountStore.canonicalUsername(recipient);
        pruneRecipientLocked(canonical, clock.getAsLong());
        RecipientQueue queue = queuesByRecipient.get(canonical);
        if (queue == null || queue.items.isEmpty()) {
            return List.of();
        }
        return List.copyOf(queue.items);
    }

    /**
     * Deletes a single queued item ONLY after explicit recipient ACK.
     */
    public synchronized boolean acknowledge(String recipient, String itemId) throws IOException {
        if (!AccountStore.isValidUsername(recipient) || itemId == null || itemId.isBlank()) {
            return false;
        }
        String canonical = AccountStore.canonicalUsername(recipient);
        pruneRecipientLocked(canonical, clock.getAsLong());
        RecipientQueue queue = queuesByRecipient.get(canonical);
        if (queue == null || queue.items.isEmpty()) {
            return false;
        }
        boolean removed = false;
        Iterator<MailboxItem> it = queue.items.iterator();
        while (it.hasNext()) {
            MailboxItem item = it.next();
            if (item.id().equals(itemId)) {
                it.remove();
                queue.totalBytes = Math.max(0L, queue.totalBytes - item.rawPayload.length);
                removed = true;
                break;
            }
        }
        if (removed) {
            if (queue.items.isEmpty()) {
                queuesByRecipient.remove(canonical);
            }
            flushRecipientLocked(canonical, queue.items.isEmpty() ? null : queue);
        }
        return removed;
    }

    public synchronized int pruneExpired() throws IOException {
        long nowMs = clock.getAsLong();
        int totalRemoved = 0;
        List<String> recipients = new ArrayList<>(queuesByRecipient.keySet());
        for (String recipient : recipients) {
            totalRemoved += pruneRecipientLocked(recipient, nowMs);
        }
        return totalRemoved;
    }

    public synchronized int countForRecipient(String recipient) throws IOException {
        if (!AccountStore.isValidUsername(recipient)) {
            return 0;
        }
        String canonical = AccountStore.canonicalUsername(recipient);
        pruneRecipientLocked(canonical, clock.getAsLong());
        RecipientQueue queue = queuesByRecipient.get(canonical);
        return queue == null ? 0 : queue.items.size();
    }

    public synchronized long bytesForRecipient(String recipient) throws IOException {
        if (!AccountStore.isValidUsername(recipient)) {
            return 0L;
        }
        String canonical = AccountStore.canonicalUsername(recipient);
        pruneRecipientLocked(canonical, clock.getAsLong());
        RecipientQueue queue = queuesByRecipient.get(canonical);
        return queue == null ? 0L : queue.totalBytes;
    }

    public synchronized int countForPair(String sender, String recipient) throws IOException {
        if (!AccountStore.isValidUsername(sender) || !AccountStore.isValidUsername(recipient)) {
            return 0;
        }
        String canonicalSender = AccountStore.canonicalUsername(sender);
        String canonicalRecipient = AccountStore.canonicalUsername(recipient);
        pruneRecipientLocked(canonicalRecipient, clock.getAsLong());
        RecipientQueue queue = queuesByRecipient.get(canonicalRecipient);
        if (queue == null) {
            return 0;
        }
        int count = 0;
        for (MailboxItem item : queue.items) {
            if (item.sender().equals(canonicalSender)) {
                count++;
            }
        }
        return count;
    }

    private int pruneRecipientLocked(String canonicalRecipient, long nowMs) throws IOException {
        RecipientQueue queue = queuesByRecipient.get(canonicalRecipient);
        if (queue == null || queue.items.isEmpty()) {
            return 0;
        }
        int removed = 0;
        Iterator<MailboxItem> it = queue.items.iterator();
        while (it.hasNext()) {
            MailboxItem item = it.next();
            if (item.expiresAtMs() <= nowMs) {
                it.remove();
                queue.totalBytes = Math.max(0L, queue.totalBytes - item.rawPayload.length);
                removed++;
            }
        }
        if (removed > 0) {
            if (queue.items.isEmpty()) {
                queuesByRecipient.remove(canonicalRecipient);
            }
            flushRecipientLocked(canonicalRecipient, queue.items.isEmpty() ? null : queue);
        }
        return removed;
    }

    private void loadFromDisk() throws IOException {
        if (!Files.isDirectory(mailboxDir)) {
            return;
        }
        long nowMs = clock.getAsLong();
        try (Stream<Path> files = Files.list(mailboxDir)) {
            for (Path file : files.toList()) {
                String name = file.getFileName().toString();
                if (!name.endsWith(".bin")) {
                    continue;
                }
                String user = name.substring(0, name.length() - 4);
                if (!AccountStore.isValidUsername(user)) {
                    continue;
                }
                String canonicalRecipient = AccountStore.canonicalUsername(user);
                RecipientQueue loaded = readRecipientFile(file, canonicalRecipient, nowMs);
                if (!loaded.items.isEmpty()) {
                    queuesByRecipient.put(canonicalRecipient, loaded);
                } else {
                    Files.deleteIfExists(file);
                }
            }
        }
    }

    private RecipientQueue readRecipientFile(Path file, String expectedRecipient, long nowMs)
            throws IOException {
        RecipientQueue queue = new RecipientQueue();
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(Files.newInputStream(file)))) {
            int magic = in.readInt();
            int version = in.readInt();
            if (magic != FILE_MAGIC || version != FILE_VERSION) {
                throw new IOException("Unsupported offline mailbox file header");
            }
            int count = in.readInt();
            if (count < 0 || count > MAX_ENVELOPES_PER_RECIPIENT) {
                throw new IOException("Invalid mailbox item count: " + count);
            }
            for (int i = 0; i < count; i++) {
                String id = in.readUTF();
                String sender = in.readUTF();
                String recipient = in.readUTF();
                String roomId = in.readUTF();
                String type = in.readUTF();
                long enqueuedAt = in.readLong();
                long expiresAt = in.readLong();
                int len = in.readInt();
                if (len <= 0 || len > FrameIO.MAX_FRAME_BYTES) {
                    throw new IOException("Invalid mailbox payload length: " + len);
                }
                byte[] payload = in.readNBytes(len);
                if (payload.length != len) {
                    throw new IOException("Unexpected EOF in mailbox file");
                }
                if (!expectedRecipient.equals(recipient)
                        || !isEligibleType(type)
                        || expiresAt <= nowMs) {
                    continue;
                }
                if (queue.items.size() < MAX_ENVELOPES_PER_RECIPIENT
                        && queue.totalBytes + payload.length <= MAX_BYTES_PER_RECIPIENT) {
                    queue.items.add(new MailboxItem(
                            id, sender, recipient, roomId, type, enqueuedAt, expiresAt, payload));
                    queue.totalBytes += payload.length;
                }
            }
        }
        return queue;
    }

    private void flushRecipientLocked(String canonicalRecipient, RecipientQueue queue)
            throws IOException {
        if (mailboxDir == null) {
            return;
        }
        Path target = mailboxDir.resolve(canonicalRecipient + ".bin");
        if (queue == null || queue.items.isEmpty()) {
            Files.deleteIfExists(target);
            return;
        }
        Files.createDirectories(mailboxDir);
        Path tmp = Files.createTempFile(mailboxDir, canonicalRecipient + "-", ".tmp");
        try {
            try (DataOutputStream out = new DataOutputStream(
                    new BufferedOutputStream(Files.newOutputStream(tmp)))) {
                out.writeInt(FILE_MAGIC);
                out.writeInt(FILE_VERSION);
                out.writeInt(queue.items.size());
                for (MailboxItem item : queue.items) {
                    out.writeUTF(item.id());
                    out.writeUTF(item.sender());
                    out.writeUTF(item.recipient());
                    out.writeUTF(item.roomId());
                    out.writeUTF(item.type());
                    out.writeLong(item.enqueuedAtMs());
                    out.writeLong(item.expiresAtMs());
                    out.writeInt(item.rawPayload.length);
                    out.write(item.rawPayload);
                }
                out.flush();
            }
            try {
                Files.move(tmp, target,
                        StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}
