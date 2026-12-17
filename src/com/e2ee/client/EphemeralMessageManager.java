package com.e2ee.client;

import javax.swing.Timer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/**
 * In-memory manager and single shared {@link javax.swing.Timer} sweep for self-destructing
 * ephemeral messages (Spec 3.1).
 *
 * <p>Honest security note: Java {@code String} values are immutable and Swing components retain
 * transient copies until removed and garbage-collected. Storing active ephemeral bodies in a
 * mutable {@code byte[]} and zeroing it on expiry or logout reduces secret retention in application
 * state, but cannot guarantee physical RAM erasure or prevent screenshots.
 */
public final class EphemeralMessageManager {

    public static final int TICK_INTERVAL_MS = 250;

    public enum TimerOption {
        OFF("Off", 0L),
        FIVE_SECONDS("5s", 5_000L),
        TEN_SECONDS("10s", 10_000L),
        THIRTY_SECONDS("30s", 30_000L),
        ONE_MINUTE("1m", 60_000L);

        private final String label;
        private final long durationMs;

        TimerOption(String label, long durationMs) {
            this.label = label;
            this.durationMs = durationMs;
        }

        public String label() {
            return label;
        }

        public long durationMs() {
            return durationMs;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    public static final class EphemeralEntry {

        private final long id;
        private final String roomId;
        private final String from;
        private final boolean own;
        private final long ts;
        private final long expiresAt;
        private final byte[] utf8Bytes;
        private boolean wiped;

        private EphemeralEntry(
                long id,
                String roomId,
                String from,
                boolean own,
                byte[] utf8Bytes,
                long ts,
                long expiresAt) {
            this.id = id;
            this.roomId = roomId;
            this.from = from;
            this.own = own;
            this.utf8Bytes = utf8Bytes;
            this.ts = ts;
            this.expiresAt = expiresAt;
        }

        public long id() {
            return id;
        }

        public String roomId() {
            return roomId;
        }

        public String from() {
            return from;
        }

        public boolean own() {
            return own;
        }

        public long ts() {
            return ts;
        }

        public long expiresAt() {
            return expiresAt;
        }

        public synchronized String decodeText() {
            if (wiped) {
                return "";
            }
            return new String(utf8Bytes, StandardCharsets.UTF_8);
        }

        public synchronized boolean isWiped() {
            return wiped;
        }

        public boolean isExpired(long nowMs) {
            return isTimestampExpired(expiresAt, nowMs);
        }

        public synchronized void wipe() {
            if (!wiped) {
                Arrays.fill(utf8Bytes, (byte) 0);
                wiped = true;
            }
        }
    }

    public interface TickListener {
        void onTick(long nowMs, int expiredCount);
    }

    private final AtomicLong nextId = new AtomicLong(1L);
    private final Map<String, List<EphemeralEntry>> byRoom = new LinkedHashMap<>();
    private final LongSupplier clock;
    private Timer swingTimer;
    private TickListener tickListener;

    public EphemeralMessageManager() {
        this(System::currentTimeMillis);
    }

    public EphemeralMessageManager(LongSupplier clock) {
        this.clock = clock == null ? System::currentTimeMillis : clock;
    }

    public static boolean isTimestampExpired(long expiresAt, long nowMs) {
        return expiresAt <= 0L || expiresAt <= nowMs;
    }

    public static String formatCountdown(long expiresAt, long nowMs) {
        long remainingMs = Math.max(0L, expiresAt - nowMs);
        long totalSeconds = (remainingMs + 999L) / 1000L;
        if (totalSeconds >= 60L) {
            long minutes = totalSeconds / 60L;
            long seconds = totalSeconds % 60L;
            return seconds == 0L ? minutes + "m" : minutes + "m " + seconds + "s";
        }
        return totalSeconds + "s";
    }

    /**
     * Binds the single shared {@link javax.swing.Timer} (250 ms) that ticks on the Swing EDT while
     * active ephemeral messages exist.
     */
    public synchronized void bindSwingTimer(TickListener listener) {
        this.tickListener = listener;
        if (swingTimer == null) {
            swingTimer = new Timer(TICK_INTERVAL_MS, e -> runSwingTick());
            swingTimer.setRepeats(true);
        }
        if (hasAnyMessages() && !swingTimer.isRunning()) {
            swingTimer.start();
        }
    }

    public synchronized void stopSwingTimer() {
        if (swingTimer != null) {
            swingTimer.stop();
        }
    }

    private void runSwingTick() {
        long nowMs = clock.getAsLong();
        int expired = pruneExpired(nowMs);
        TickListener listener;
        synchronized (this) {
            listener = this.tickListener;
            if (!hasAnyMessages() && swingTimer != null && swingTimer.isRunning()) {
                swingTimer.stop();
            }
        }
        if (listener != null) {
            listener.onTick(nowMs, expired);
        }
    }

    /**
     * Registers an ephemeral message taking ownership of {@code utf8Bytes} so its contents can be
     * zeroed in place upon expiry. Returns {@code null} (and immediately zeroes {@code utf8Bytes})
     * if {@code expiresAt} has already passed.
     */
    public synchronized EphemeralEntry addMessage(
            String roomId,
            String from,
            boolean own,
            byte[] utf8Bytes,
            long ts,
            long expiresAt,
            long nowMs) {
        if (utf8Bytes == null) {
            throw new IllegalArgumentException("utf8Bytes must not be null");
        }
        if (roomId == null || roomId.isBlank() || isTimestampExpired(expiresAt, nowMs)) {
            Arrays.fill(utf8Bytes, (byte) 0);
            return null;
        }
        EphemeralEntry entry = new EphemeralEntry(
                nextId.getAndIncrement(), roomId, from, own, utf8Bytes, ts, expiresAt);
        byRoom.computeIfAbsent(roomId, k -> new ArrayList<>()).add(entry);
        if (swingTimer != null && !swingTimer.isRunning()) {
            swingTimer.start();
        }
        return entry;
    }

    public synchronized List<EphemeralEntry> getMessages(String roomId) {
        List<EphemeralEntry> list = byRoom.get(roomId);
        if (list == null || list.isEmpty()) {
            return Collections.emptyList();
        }
        return List.copyOf(list);
    }

    public synchronized boolean hasAnyMessages() {
        for (List<EphemeralEntry> list : byRoom.values()) {
            if (!list.isEmpty()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Removes all messages expired at {@code nowMs}, zeroing each message's {@code byte[]} buffer.
     */
    public synchronized int pruneExpired(long nowMs) {
        int removed = 0;
        Iterator<Map.Entry<String, List<EphemeralEntry>>> roomIt = byRoom.entrySet().iterator();
        while (roomIt.hasNext()) {
            Map.Entry<String, List<EphemeralEntry>> roomEntry = roomIt.next();
            List<EphemeralEntry> list = roomEntry.getValue();
            Iterator<EphemeralEntry> msgIt = list.iterator();
            while (msgIt.hasNext()) {
                EphemeralEntry msg = msgIt.next();
                if (msg.isExpired(nowMs)) {
                    msg.wipe();
                    msgIt.remove();
                    removed++;
                }
            }
            if (list.isEmpty()) {
                roomIt.remove();
            }
        }
        return removed;
    }

    public synchronized void wipeRoom(String roomId) {
        if (roomId == null) {
            return;
        }
        List<EphemeralEntry> list = byRoom.remove(roomId);
        if (list != null) {
            for (EphemeralEntry entry : list) {
                entry.wipe();
            }
        }
        if (!hasAnyMessages() && swingTimer != null && swingTimer.isRunning()) {
            swingTimer.stop();
        }
    }

    public synchronized void wipeAll() {
        for (List<EphemeralEntry> list : byRoom.values()) {
            for (EphemeralEntry entry : list) {
                entry.wipe();
            }
        }
        byRoom.clear();
        if (swingTimer != null && swingTimer.isRunning()) {
            swingTimer.stop();
        }
    }
}
