package com.e2ee.client;

import java.io.Closeable;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongSupplier;

/**
 * Background traffic-padding scheduler using a {@link ScheduledExecutorService} to emit
 * fixed-size encrypted {@code dummy} envelopes when the client is idle (Spec 3.5).
 *
 * <p>Calling {@link #recordRealTraffic()} resets the idle timer so dummy frames are only sent
 * when no legitimate envelope has been transmitted for {@code intervalMs}.
 */
public final class DummyTrafficScheduler implements Closeable {

    public static final long DEFAULT_INTERVAL_MS = 3_000L;
    public static final long MIN_INTERVAL_MS = 1_000L;
    public static final long MAX_INTERVAL_MS = 30_000L;
    private static final long POLL_PERIOD_MS = 500L;

    @FunctionalInterface
    public interface DummySender {
        void sendDummyIfReady() throws Exception;
    }

    @FunctionalInterface
    public interface ErrorHandler {
        void onError(Exception ex);
    }

    private final DummySender sender;
    private final ErrorHandler errorHandler;
    private final LongSupplier clock;
    private final ScheduledExecutorService executor;
    private final AtomicInteger dummiesSentCount = new AtomicInteger(0);

    private volatile boolean enabled;
    private volatile long intervalMs;
    private volatile long lastActivityMs;
    private volatile boolean closed;

    public DummyTrafficScheduler(DummySender sender) {
        this(sender, null, System::currentTimeMillis, DEFAULT_INTERVAL_MS, false, true);
    }

    public DummyTrafficScheduler(
            DummySender sender,
            ErrorHandler errorHandler,
            LongSupplier clock,
            long intervalMs,
            boolean enabled) {
        this(sender, errorHandler, clock, intervalMs, enabled, true);
    }

    public DummyTrafficScheduler(
            DummySender sender,
            ErrorHandler errorHandler,
            LongSupplier clock,
            long intervalMs,
            boolean enabled,
            boolean startBackgroundExecutor) {
        if (sender == null) {
            throw new IllegalArgumentException("DummySender must not be null");
        }
        this.sender = sender;
        this.errorHandler = errorHandler;
        this.clock = clock == null ? System::currentTimeMillis : clock;
        this.intervalMs = clampInterval(intervalMs);
        this.enabled = enabled;
        this.lastActivityMs = this.clock.getAsLong();
        if (startBackgroundExecutor) {
            this.executor = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "e2ee-dummy-traffic");
                t.setDaemon(true);
                return t;
            });
            this.executor.scheduleWithFixedDelay(
                    this::safeTick, POLL_PERIOD_MS, POLL_PERIOD_MS, TimeUnit.MILLISECONDS);
        } else {
            this.executor = null;
        }
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
        if (enabled) {
            this.lastActivityMs = clock.getAsLong();
        }
    }

    public long getIntervalMs() {
        return intervalMs;
    }

    public void setIntervalMs(long intervalMs) {
        this.intervalMs = clampInterval(intervalMs);
    }

    public int getDummiesSentCount() {
        return dummiesSentCount.get();
    }

    /**
     * Records transmission of a legitimate envelope, deferring the next idle dummy frame.
     */
    public void recordRealTraffic() {
        lastActivityMs = clock.getAsLong();
    }

    /**
     * Checks whether the idle interval has elapsed and, if enabled, emits one dummy envelope.
     * Exposed for deterministic clock-driven unit testing as well as background execution.
     */
    public synchronized boolean tickIfIdle() {
        if (closed || !enabled) {
            return false;
        }
        long now = clock.getAsLong();
        if (now - lastActivityMs < intervalMs) {
            return false;
        }
        lastActivityMs = now;
        try {
            sender.sendDummyIfReady();
            dummiesSentCount.incrementAndGet();
            return true;
        } catch (Exception ex) {
            if (errorHandler != null) {
                errorHandler.onError(ex);
            }
            return false;
        }
    }

    private void safeTick() {
        try {
            tickIfIdle();
        } catch (Throwable t) {
            if (errorHandler != null && t instanceof Exception ex) {
                errorHandler.onError(ex);
            }
        }
    }

    @Override
    public void close() {
        closed = true;
        enabled = false;
        if (executor != null) {
            executor.shutdownNow();
        }
    }

    public static long clampInterval(long ms) {
        return Math.max(MIN_INTERVAL_MS, Math.min(MAX_INTERVAL_MS, ms));
    }
}
