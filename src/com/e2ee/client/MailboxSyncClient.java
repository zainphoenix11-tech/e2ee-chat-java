package com.e2ee.client;

import com.e2ee.common.Control;
import com.e2ee.common.Envelope;
import com.e2ee.server.OfflineMailboxStore;

import java.io.Closeable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Client-side offline mailbox synchronization coordinator.
 *
 * <p>Protocol flow:
 * <ol>
 *   <li>Sends {@code READY} after connecting (or on demand) to request queued offline DMs.</li>
 *   <li>Receives {@code MAILBOX_ITEM} metadata frames paired with their raw {@code ENVELOPE}.</li>
 *   <li>Verifies signature, deduplicates by signature via {@link com.e2ee.crypto.ReplayCache},
 *       decrypts via {@link E2eeSession}, and persists via {@link PersistenceHandler}
 *       <strong>before</strong> sending {@code MAILBOX_ACK}.</li>
 * </ol>
 */
public final class MailboxSyncClient implements ChatClientListener, Closeable {

    public record PendingItemMeta(
            String id,
            String roomId,
            String from,
            String type,
            long enqueuedAtMs,
            long expiresAtMs) {
    }

    /**
     * Synchronous persistence contract invoked before sending {@code MAILBOX_ACK}.
     * Returning {@code true} authorizes ACK; returning {@code false} or throwing suppresses ACK
     * so the server retains the envelope for re-delivery.
     */
    @FunctionalInterface
    public interface PersistenceHandler {
        boolean persistBeforeAck(
                PendingItemMeta meta,
                Envelope envelope,
                E2eeSession.IncomingResult result) throws Exception;
    }

    public interface Listener {
        default void onConnected() {
        }

        default void onDisconnected(String reason) {
        }

        default void onReconnecting(int attempt, long delayMs) {
        }

        default void onControl(Control control) {
        }

        default void onLiveEnvelope(Envelope envelope, byte[] rawPayload) {
        }

        default void onEnvelopeSent(Envelope envelope, byte[] rawPayload) {
        }

        default void onError(String message) {
        }

        default void onMailboxSyncStarted(int pendingCount) {
        }

        default void onMailboxRawEnvelope(
                PendingItemMeta meta, Envelope envelope, byte[] rawPayload) {
        }

        default void onMailboxItemApplied(
                PendingItemMeta meta, Envelope envelope, E2eeSession.IncomingResult result) {
        }

        default void onMailboxDuplicateDeduped(PendingItemMeta meta, Envelope envelope) {
        }

        default void onMailboxItemDropped(PendingItemMeta meta, String reason) {
        }

        default void onMailboxItemDeferred(PendingItemMeta meta, String reason) {
        }

        default void onMailboxAcked(String itemId, boolean removed) {
        }

        default void onMailboxSyncCompleted(int deliveredCount) {
        }

        default void onMailboxQueued(
                String roomId, String recipient, String type, long expiresAtMs) {
        }
    }

    private final ChatClient client;
    private final E2eeSession session;
    private final PersistenceHandler persistenceHandler;
    private final Listener listener;
    private final boolean autoReadyOnConnect;
    private final ExecutorService workerExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "e2ee-mailbox-sync");
        t.setDaemon(true);
        return t;
    });
    private final Map<String, List<String>> deferredFragmentAckIds = new LinkedHashMap<>();
    private final Set<String> ackedItemIds = ConcurrentHashMap.newKeySet();

    private volatile PendingItemMeta pendingMeta;
    private volatile boolean closed;

    public MailboxSyncClient(
            ChatClient client,
            E2eeSession session,
            PersistenceHandler persistenceHandler,
            Listener listener) {
        this(client, session, persistenceHandler, listener, true);
    }

    public MailboxSyncClient(
            ChatClient client,
            E2eeSession session,
            PersistenceHandler persistenceHandler,
            Listener listener,
            boolean autoReadyOnConnect) {
        if (client == null || session == null) {
            throw new IllegalArgumentException("ChatClient and E2eeSession must not be null");
        }
        this.client = client;
        this.session = session;
        this.persistenceHandler = persistenceHandler != null
                ? persistenceHandler
                : (meta, env, res) -> true;
        this.listener = listener != null ? listener : new Listener() {};
        this.autoReadyOnConnect = autoReadyOnConnect;
    }

    public void sendReady() throws IOException {
        if (closed || !client.isConnected()) {
            return;
        }
        client.sendControl(Control.ready(UUID.randomUUID().toString()));
    }

    @Override
    public void onConnected() {
        pendingMeta = null;
        if (!closed) {
            workerExecutor.execute(deferredFragmentAckIds::clear);
        }
        listener.onConnected();
        if (autoReadyOnConnect && !closed) {
            try {
                sendReady();
            } catch (IOException e) {
                listener.onError("Mailbox READY failed: " + e.getMessage());
            }
        }
    }

    @Override
    public void onDisconnected(String reason) {
        pendingMeta = null;
        listener.onDisconnected(reason);
    }

    @Override
    public void onReconnecting(int attempt, long delayMs) {
        listener.onReconnecting(attempt, delayMs);
    }

    @Override
    public void onEnvelopeSent(Envelope envelope, byte[] rawPayload) {
        listener.onEnvelopeSent(envelope, rawPayload);
    }

    @Override
    public void onError(String message) {
        listener.onError(message);
    }

    @Override
    public void onControl(Control control) {
        if (control == null) {
            return;
        }
        String op = control.getOp();
        switch (op) {
            case Control.OP_MAILBOX_SYNC_START -> {
                int count = parseIntOrZero(control.get("count"));
                listener.onMailboxSyncStarted(count);
            }
            case Control.OP_MAILBOX_ITEM -> {
                String id = control.get("id");
                if (id != null && !id.isBlank()) {
                    pendingMeta = new PendingItemMeta(
                            id,
                            control.get("roomId"),
                            control.get("from"),
                            control.get("type"),
                            parseLongOrZero(control.get("enqueuedAt")),
                            parseLongOrZero(control.get("expiresAt")));
                }
            }
            case Control.OP_MAILBOX_SYNC_DONE -> {
                pendingMeta = null;
                int deliveredCount = parseIntOrZero(control.get("deliveredCount"));
                if (!closed) {
                    workerExecutor.execute(() -> listener.onMailboxSyncCompleted(deliveredCount));
                }
            }
            case Control.OP_MAILBOX_ACK_OK -> {
                String id = control.get("id");
                boolean removed = Boolean.parseBoolean(control.get("removed"));
                listener.onMailboxAcked(id, removed);
            }
            case Control.OP_MAILBOX_QUEUED -> {
                listener.onMailboxQueued(
                        control.get("roomId"),
                        control.get("recipient"),
                        control.get("type"),
                        parseLongOrZero(control.get("expiresAt")));
            }
            default -> listener.onControl(control);
        }
    }

    @Override
    public void onEnvelope(Envelope envelope, byte[] rawPayload) {
        PendingItemMeta meta = pendingMeta;
        pendingMeta = null;
        if (meta == null) {
            listener.onLiveEnvelope(envelope, rawPayload);
            return;
        }
        listener.onMailboxRawEnvelope(meta, envelope, rawPayload);
        if (!closed) {
            workerExecutor.execute(() -> processMailboxDelivery(meta, envelope));
        }
    }

    private void processMailboxDelivery(PendingItemMeta meta, Envelope envelope) {
        if (closed) {
            return;
        }
        if (!OfflineMailboxStore.isEligibleType(envelope.getType())) {
            listener.onMailboxItemDropped(meta, "unsupported-type");
            sendAck(meta.id());
            return;
        }

        byte[] sig = envelope.getSig();
        boolean alreadySeenBefore = session.getReplayCache().contains(sig);
        E2eeSession.IncomingResult result = session.processIncoming(envelope);

        if (result instanceof E2eeSession.FragmentBuffered) {
            String fragKey = meta.roomId() + "\0" + meta.from();
            deferredFragmentAckIds.computeIfAbsent(fragKey, k -> new ArrayList<>()).add(meta.id());
            return;
        }

        if (result instanceof E2eeSession.Dropped dropped) {
            String reason = dropped.reason();
            if ("replay".equals(reason)) {
                listener.onMailboxDuplicateDeduped(meta, envelope);
                sendAck(meta.id());
                return;
            }
            if ("peer-blocked".equals(reason) || "unknown-sender".equals(reason)) {
                listener.onMailboxItemDeferred(meta, reason);
                return;
            }
            if ("expired".equals(reason)) {
                if (!persistQuietly(meta, envelope, result, alreadySeenBefore, sig)) {
                    return;
                }
            }
            listener.onMailboxItemDropped(meta, reason);
            sendAck(meta.id());
            return;
        }

        if (!persistQuietly(meta, envelope, result, alreadySeenBefore, sig)) {
            return;
        }

        listener.onMailboxItemApplied(meta, envelope, result);

        String fragKey = meta.roomId() + "\0" + meta.from();
        List<String> fragmentIds = deferredFragmentAckIds.remove(fragKey);
        if (fragmentIds != null) {
            for (String fragId : fragmentIds) {
                sendAck(fragId);
            }
        }
        sendAck(meta.id());
    }

    private boolean persistQuietly(
            PendingItemMeta meta,
            Envelope envelope,
            E2eeSession.IncomingResult result,
            boolean alreadySeenBefore,
            byte[] sig) {
        try {
            boolean saved = persistenceHandler.persistBeforeAck(meta, envelope, result);
            if (!saved && !alreadySeenBefore) {
                session.getReplayCache().remove(sig);
            }
            return saved;
        } catch (Exception e) {
            if (!alreadySeenBefore) {
                session.getReplayCache().remove(sig);
            }
            listener.onError("Failed to save offline message before ACK: " + e.getMessage());
            return false;
        }
    }

    private void sendAck(String itemId) {
        if (closed || itemId == null || itemId.isBlank() || !client.isConnected()) {
            return;
        }
        if (!ackedItemIds.add(itemId)) {
            return;
        }
        try {
            client.sendControl(Control.mailboxAck(itemId));
        } catch (IOException e) {
            ackedItemIds.remove(itemId);
        }
    }

    @Override
    public void close() {
        closed = true;
        workerExecutor.shutdownNow();
    }

    private static int parseIntOrZero(String raw) {
        if (raw == null || raw.isBlank()) {
            return 0;
        }
        try {
            return Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static long parseLongOrZero(String raw) {
        if (raw == null || raw.isBlank()) {
            return 0L;
        }
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            return 0L;
        }
    }
}
