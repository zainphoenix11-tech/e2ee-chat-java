package com.e2ee.client;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/**
 * Pure binary codec, validation, normalized coordinate math, ~30 Hz stroke batcher, and
 * per-sender sliding-window rate limiter for encrypted {@code whiteboard} envelopes (Spec 4.2).
 *
 * <p>Whiteboard state is strictly transient in-memory per room and never persisted to disk.
 */
public final class WhiteboardCodec {

    public static final byte PAYLOAD_VERSION = 1;
    public static final byte OP_STROKE = 1;
    public static final byte OP_CLEAR = 2;

    public static final int LOGICAL_WIDTH = 800;
    public static final int LOGICAL_HEIGHT = 500;
    public static final int MAX_STROKES = 2000;
    public static final int MAX_POINTS_PER_BATCH = 200;
    public static final long BATCH_INTERVAL_MS = 33L;
    public static final int MAX_ID_LENGTH = 40;
    public static final int MIN_WIDTH = 1;
    public static final int MAX_WIDTH = 20;
    public static final int MAX_PAYLOAD_BYTES = 16 * 1024;
    public static final int RATE_LIMIT_PER_SEC = 60;

    public static final List<String> PRESET_COLORS = List.of(
            "#E6EDF3",
            "#EF4444",
            "#F59E0B",
            "#22C55E",
            "#3B82F6",
            "#A855F7",
            "#EC4899",
            "#06B6D4");

    private static final Pattern HEX_COLOR_PATTERN = Pattern.compile("^#[0-9a-fA-F]{6}$");

    public record Point(double x, double y) {
        public Point {
            if (!Double.isFinite(x) || !Double.isFinite(y)) {
                throw new IllegalArgumentException("Point coordinates must be finite");
            }
            x = clampAndRoundCoord(x);
            y = clampAndRoundCoord(y);
        }
    }

    public record Stroke(String id, String colorHex, int width, List<Point> points) {
        public Stroke {
            points = List.copyOf(points);
        }
    }

    public sealed interface Payload permits StrokePayload, ClearPayload {
    }

    public record StrokePayload(String id, String colorHex, int width, List<Point> points)
            implements Payload {
        public StrokePayload {
            if (id == null || id.isBlank() || id.length() > MAX_ID_LENGTH) {
                throw new IllegalArgumentException("Invalid stroke id");
            }
            if (colorHex == null || !HEX_COLOR_PATTERN.matcher(colorHex).matches()) {
                throw new IllegalArgumentException("Invalid stroke color: " + colorHex);
            }
            colorHex = colorHex.toUpperCase(Locale.ROOT);
            if (width < MIN_WIDTH || width > MAX_WIDTH) {
                throw new IllegalArgumentException("Invalid stroke width: " + width);
            }
            if (points == null || points.isEmpty() || points.size() > MAX_POINTS_PER_BATCH) {
                throw new IllegalArgumentException("Invalid batch point count");
            }
            points = List.copyOf(points);
        }
    }

    public record ClearPayload() implements Payload {
    }

    private WhiteboardCodec() {
    }

    public static double clampAndRoundCoord(double value) {
        if (!Double.isFinite(value)) {
            throw new IllegalArgumentException("Coordinate must be finite");
        }
        double clamped = Math.min(1.0, Math.max(0.0, value));
        double rounded = Math.round(clamped * 10_000.0) / 10_000.0;
        return rounded == 0.0 ? 0.0 : rounded;
    }

    public static Point normalizePoint(double px, double py, int width, int height) {
        double nx = (width > 0 && Double.isFinite(px)) ? (px / width) : 0.0;
        double ny = (height > 0 && Double.isFinite(py)) ? (py / height) : 0.0;
        return new Point(nx, ny);
    }

    public static byte[] encode(Payload payload) {
        if (payload == null) {
            throw new IllegalArgumentException("Whiteboard payload must not be null");
        }
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
            DataOutputStream out = new DataOutputStream(baos);
            out.writeByte(PAYLOAD_VERSION);
            if (payload instanceof ClearPayload) {
                out.writeByte(OP_CLEAR);
            } else if (payload instanceof StrokePayload stroke) {
                out.writeByte(OP_STROKE);
                out.writeUTF(stroke.id());
                out.writeUTF(stroke.colorHex());
                out.writeInt(stroke.width());
                out.writeInt(stroke.points().size());
                for (Point pt : stroke.points()) {
                    out.writeDouble(pt.x());
                    out.writeDouble(pt.y());
                }
            }
            out.flush();
            byte[] bytes = baos.toByteArray();
            if (bytes.length > MAX_PAYLOAD_BYTES) {
                throw new IllegalArgumentException("Whiteboard payload exceeds 16 KiB limit");
            }
            return bytes;
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream failure", e);
        }
    }

    /**
     * Decodes and validates an untrusted binary {@code whiteboard} payload.
     * Returns {@code null} on any malformed, out-of-range, NaN/Infinity, or oversized input.
     */
    public static Payload decodeOrNull(byte[] bytes) {
        if (bytes == null || bytes.length < 2 || bytes.length > MAX_PAYLOAD_BYTES) {
            return null;
        }
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes));
            byte version = in.readByte();
            if (version != PAYLOAD_VERSION) {
                return null;
            }
            byte op = in.readByte();
            if (op == OP_CLEAR) {
                return in.available() == 0 ? new ClearPayload() : null;
            }
            if (op != OP_STROKE) {
                return null;
            }
            String id = in.readUTF();
            if (id.isBlank() || id.length() > MAX_ID_LENGTH) {
                return null;
            }
            String color = in.readUTF();
            if (!HEX_COLOR_PATTERN.matcher(color).matches()) {
                return null;
            }
            int width = in.readInt();
            if (width < MIN_WIDTH || width > MAX_WIDTH) {
                return null;
            }
            int count = in.readInt();
            if (count < 1 || count > MAX_POINTS_PER_BATCH) {
                return null;
            }
            long expectedRemainingBytes = (long) count * 16L;
            if (in.available() != expectedRemainingBytes) {
                return null;
            }
            List<Point> points = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                double x = in.readDouble();
                double y = in.readDouble();
                if (!Double.isFinite(x) || !Double.isFinite(y)) {
                    return null;
                }
                points.add(new Point(x, y));
            }
            if (in.available() != 0) {
                return null;
            }
            return new StrokePayload(id, color, width, points);
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    public static List<Stroke> applyPayload(List<Stroke> current, Payload payload) {
        return applyPayload(current, payload, MAX_STROKES);
    }

    public static List<Stroke> applyPayload(List<Stroke> current, Payload payload, int maxStrokes) {
        if (payload instanceof ClearPayload) {
            return List.of();
        }
        if (!(payload instanceof StrokePayload sp)) {
            return current == null ? List.of() : List.copyOf(current);
        }
        List<Stroke> next = current == null ? new ArrayList<>() : new ArrayList<>(current);
        for (int i = 0; i < next.size(); i++) {
            Stroke existing = next.get(i);
            if (existing.id().equals(sp.id())) {
                List<Point> merged = new ArrayList<>(existing.points().size() + sp.points().size());
                merged.addAll(existing.points());
                merged.addAll(sp.points());
                next.set(i, new Stroke(existing.id(), existing.colorHex(), existing.width(), merged));
                return List.copyOf(next);
            }
        }
        next.add(new Stroke(sp.id(), sp.colorHex(), sp.width(), sp.points()));
        if (next.size() > maxStrokes) {
            next = new ArrayList<>(next.subList(next.size() - maxStrokes, next.size()));
        }
        return List.copyOf(next);
    }

    /**
     * Batches points for a single in-progress stroke at most once every {@code intervalMs}
     * (default 33 ms, ~30 sends/second), capping each batch at {@code maxBatchPoints} (default 200).
     */
    public static final class StrokeBatcher {
        private final String id;
        private final String colorHex;
        private final int width;
        private final long intervalMs;
        private final int maxBatchPoints;
        private final LongSupplier clock;
        private final Consumer<StrokePayload> onBatch;

        private final List<Point> buffer = new ArrayList<>();
        private long lastEmitAt = Long.MIN_VALUE;
        private boolean finished;
        private boolean cancelled;

        public StrokeBatcher(
                String id,
                String colorHex,
                int width,
                Consumer<StrokePayload> onBatch) {
            this(id, colorHex, width, BATCH_INTERVAL_MS, MAX_POINTS_PER_BATCH, System::currentTimeMillis, onBatch);
        }

        public StrokeBatcher(
                String id,
                String colorHex,
                int width,
                long intervalMs,
                int maxBatchPoints,
                LongSupplier clock,
                Consumer<StrokePayload> onBatch) {
            if (id == null || id.isBlank() || id.length() > MAX_ID_LENGTH) {
                throw new IllegalArgumentException("Invalid stroke id");
            }
            if (colorHex == null || !HEX_COLOR_PATTERN.matcher(colorHex).matches()) {
                throw new IllegalArgumentException("Invalid stroke color");
            }
            if (width < MIN_WIDTH || width > MAX_WIDTH) {
                throw new IllegalArgumentException("Invalid stroke width");
            }
            if (intervalMs <= 0L || maxBatchPoints < 1 || maxBatchPoints > MAX_POINTS_PER_BATCH) {
                throw new IllegalArgumentException("Invalid batcher configuration");
            }
            this.id = id;
            this.colorHex = colorHex.toUpperCase(Locale.ROOT);
            this.width = width;
            this.intervalMs = intervalMs;
            this.maxBatchPoints = maxBatchPoints;
            this.clock = clock == null ? System::currentTimeMillis : clock;
            this.onBatch = onBatch;
        }

        public String getId() {
            return id;
        }

        public synchronized void addPoint(Point point) {
            if (cancelled || finished || point == null) {
                return;
            }
            buffer.add(point);
        }

        public synchronized void finish() {
            finished = true;
        }

        public synchronized void cancel() {
            cancelled = true;
            buffer.clear();
        }

        public synchronized int getPendingCount() {
            return buffer.size();
        }

        public synchronized boolean isDone() {
            return cancelled || (finished && buffer.isEmpty());
        }

        /**
         * Emits at most one batch of up to {@code maxBatchPoints} if at least {@code intervalMs}
         * has elapsed since the previous emit (or immediately on the very first flush after a point
         * was buffered when {@code forceFirstInterval} is false, or respecting intervalMs).
         *
         * @return {@code true} if a batch was emitted
         */
        public boolean flushIfDue() {
            StrokePayload payload;
            synchronized (this) {
                if (cancelled || buffer.isEmpty()) {
                    return false;
                }
                long now = clock.getAsLong();
                if (lastEmitAt != Long.MIN_VALUE && (now - lastEmitAt) < intervalMs) {
                    return false;
                }
                int take = Math.min(maxBatchPoints, buffer.size());
                List<Point> slice = new ArrayList<>(buffer.subList(0, take));
                buffer.subList(0, take).clear();
                lastEmitAt = now;
                payload = new StrokePayload(id, colorHex, width, slice);
            }
            if (onBatch != null) {
                onBatch.accept(payload);
            }
            return true;
        }
    }

    /**
     * Sliding-window per-sender rate limiter for incoming {@code whiteboard} envelopes.
     */
    public static final class PeerRateLimiter {
        private final int maxPerWindow;
        private final long windowMs;
        private final LongSupplier clock;
        private final Map<String, Deque<Long>> timestampsByPeer = new HashMap<>();

        public PeerRateLimiter() {
            this(RATE_LIMIT_PER_SEC, 1000L, System::currentTimeMillis);
        }

        public PeerRateLimiter(int maxPerWindow, long windowMs, LongSupplier clock) {
            if (maxPerWindow <= 0 || windowMs <= 0L) {
                throw new IllegalArgumentException("Rate limit bounds must be positive");
            }
            this.maxPerWindow = maxPerWindow;
            this.windowMs = windowMs;
            this.clock = clock == null ? System::currentTimeMillis : clock;
        }

        public synchronized boolean allow(String peerId) {
            if (peerId == null || peerId.isBlank()) {
                return false;
            }
            long now = clock.getAsLong();
            long cutoff = now - windowMs;
            Deque<Long> deque = timestampsByPeer.computeIfAbsent(peerId, k -> new ArrayDeque<>());
            while (!deque.isEmpty() && deque.peekFirst() <= cutoff) {
                deque.removeFirst();
            }
            if (deque.size() >= maxPerWindow) {
                return false;
            }
            deque.addLast(now);
            return true;
        }

        public synchronized void reset(String peerId) {
            if (peerId == null) {
                timestampsByPeer.clear();
            } else {
                timestampsByPeer.remove(peerId);
            }
        }
    }
}
