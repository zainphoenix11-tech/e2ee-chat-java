package com.e2ee.test;

import com.e2ee.client.CodePadCodec;
import com.e2ee.client.E2eeSession;
import com.e2ee.client.WhiteboardCodec;
import com.e2ee.common.Envelope;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Phase J10 tests: whiteboard &amp; code pad (Spec 4.2) payload validation, ~30 Hz batching,
 * per-sender rate limiting, last-writer-wins (LWW) conflict resolution, and signed E2EE round trips.
 */
public final class PhaseJ10Tests {

    private PhaseJ10Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J10: whiteboard and codepad payload validation",
                PhaseJ10Tests::testPayloadValidation);
        runner.run("J10: whiteboard batching at ~30 Hz and 2000-stroke cap",
                PhaseJ10Tests::testWhiteboardBatchingAndStrokeCap);
        runner.run("J10: whiteboard per-sender sliding-window rate limiter",
                PhaseJ10Tests::testWhiteboardRateLimit);
        runner.run("J10: codepad LWW resolution and deterministic tie-break",
                PhaseJ10Tests::testCodePadLwwResolution);
        runner.run("J10: signed E2EE whiteboard and codepad envelope round trips",
                PhaseJ10Tests::testEncryptedWhiteboardAndCodePadRoundTrips);
    }

    private static void testPayloadValidation() throws Exception {
        // Valid stroke clamps out-of-range finite coords to [0..1] and rounds to 4 decimals.
        WhiteboardCodec.StrokePayload valid = new WhiteboardCodec.StrokePayload(
                "s-1",
                "#3b82f6",
                4,
                List.of(
                        new WhiteboardCodec.Point(-0.2, 1.5),
                        new WhiteboardCodec.Point(0.123456, 0.876543)));
        WhiteboardCodec.Payload decoded = WhiteboardCodec.decodeOrNull(WhiteboardCodec.encode(valid));
        TestRunner.assertTrue(decoded instanceof WhiteboardCodec.StrokePayload, "Valid stroke decodes");
        WhiteboardCodec.StrokePayload ds = (WhiteboardCodec.StrokePayload) decoded;
        TestRunner.assertEquals(0.0, ds.points().get(0).x(), "Negative coord clamped to 0");
        TestRunner.assertEquals(1.0, ds.points().get(0).y(), "Coord >1 clamped to 1");
        TestRunner.assertEquals(0.1235, ds.points().get(1).x(), "Coord rounded to 4 decimals");

        // Clear payload round-trips cleanly.
        WhiteboardCodec.Payload clear =
                WhiteboardCodec.decodeOrNull(WhiteboardCodec.encode(new WhiteboardCodec.ClearPayload()));
        TestRunner.assertTrue(clear instanceof WhiteboardCodec.ClearPayload, "Clear payload decodes");

        // Reject malformed raw binary whiteboard payloads (bad op, bad color, bad width, NaN, >200 pts).
        TestRunner.assertTrue(WhiteboardCodec.decodeOrNull(new byte[] { 1, 99 }) == null,
                "Unknown whiteboard op rejected");
        TestRunner.assertTrue(
                WhiteboardCodec.decodeOrNull(rawStrokeBytes("s1", "red", 4, 1, 0.5, 0.5)) == null,
                "Non-hex color rejected");
        TestRunner.assertTrue(
                WhiteboardCodec.decodeOrNull(rawStrokeBytes("s1", "#FFFFFF", 0, 1, 0.5, 0.5)) == null,
                "Width 0 rejected");
        TestRunner.assertTrue(
                WhiteboardCodec.decodeOrNull(rawStrokeBytes("s1", "#FFFFFF", 21, 1, 0.5, 0.5)) == null,
                "Width 21 rejected");
        TestRunner.assertTrue(
                WhiteboardCodec.decodeOrNull(rawStrokeBytes("s1", "#FFFFFF", 4, 1, Double.NaN, 0.5)) == null,
                "NaN coordinate rejected");
        TestRunner.assertTrue(
                WhiteboardCodec.decodeOrNull(
                        rawStrokeBytes("s1", "#FFFFFF", 4, 1, Double.POSITIVE_INFINITY, 0.5)) == null,
                "Infinity coordinate rejected");
        TestRunner.assertTrue(
                WhiteboardCodec.decodeOrNull(rawStrokeBytes("a".repeat(41), "#FFFFFF", 4, 1, 0.5, 0.5)) == null,
                "Stroke id > 40 chars rejected");
        TestRunner.assertTrue(
                WhiteboardCodec.decodeOrNull(rawStrokeBytes("s1", "#FFFFFF", 4, 201, 0.5, 0.5)) == null,
                "Point count > 200 rejected");

        // CodePad validation: accepts valid, rejects negative rev, bad language, >20,000 chars.
        CodePadCodec.CodePadState validPad = new CodePadCodec.CodePadState(3L, "int x = 1;", "Java");
        CodePadCodec.CodePadState decodedPad = CodePadCodec.decodeOrNull(CodePadCodec.encode(validPad));
        TestRunner.assertEquals(validPad, decodedPad, "Valid codepad state round-trips");

        TestRunner.assertTrue(
                CodePadCodec.decodeOrNull(rawCodePadBytes(-1L, "Java", "abc")) == null,
                "Negative revision rejected");
        TestRunner.assertTrue(
                CodePadCodec.decodeOrNull(rawCodePadBytes(1L, "Ruby", "abc")) == null,
                "Unsupported language rejected");
        TestRunner.assertTrue(
                CodePadCodec.decodeOrNull(
                        rawCodePadBytes(1L, "Text", "x".repeat(CodePadCodec.MAX_CONTENT_LENGTH + 1))) == null,
                "CodePad > 20,000 chars rejected");
    }

    private static void testWhiteboardBatchingAndStrokeCap() {
        AtomicLong clock = new AtomicLong(10_000L);
        List<WhiteboardCodec.StrokePayload> emitted = new ArrayList<>();
        WhiteboardCodec.StrokeBatcher batcher = new WhiteboardCodec.StrokeBatcher(
                "stroke-42",
                "#22C55E",
                6,
                WhiteboardCodec.BATCH_INTERVAL_MS,
                WhiteboardCodec.MAX_POINTS_PER_BATCH,
                clock::get,
                emitted::add);

        for (int i = 0; i < 450; i++) {
            batcher.addPoint(new WhiteboardCodec.Point((i % 100) / 100.0, 0.5));
        }
        batcher.finish();
        TestRunner.assertEquals(450, batcher.getPendingCount(), "450 points queued before flush");

        // First flush succeeds immediately with max 200 points.
        TestRunner.assertTrue(batcher.flushIfDue(), "First batch emits immediately");
        TestRunner.assertEquals(1, emitted.size(), "1 batch emitted");
        TestRunner.assertEquals(200, emitted.get(0).points().size(), "First batch capped at 200");
        TestRunner.assertEquals("stroke-42", emitted.get(0).id(), "Stroke ID preserved");

        // 20 ms later (< 33 ms): throttled.
        clock.addAndGet(20L);
        TestRunner.assertFalse(batcher.flushIfDue(), "Must throttle before 33 ms interval");

        // At 33 ms: second batch of 200 emits.
        clock.addAndGet(13L);
        TestRunner.assertTrue(batcher.flushIfDue(), "Second batch emits at 33 ms");
        TestRunner.assertEquals(200, emitted.get(1).points().size(), "Second batch capped at 200");

        // Another 33 ms: final 50 emit and batcher completes.
        clock.addAndGet(33L);
        TestRunner.assertTrue(batcher.flushIfDue(), "Third batch emits remaining 50");
        TestRunner.assertEquals(50, emitted.get(2).points().size(), "Third batch has remaining 50");
        TestRunner.assertTrue(batcher.isDone(), "Batcher done after finish and empty queue");

        // Applying batches merges into one stroke, and exceeding MAX_STROKES drops oldest.
        List<WhiteboardCodec.Stroke> board = List.of();
        for (WhiteboardCodec.StrokePayload batch : emitted) {
            board = WhiteboardCodec.applyPayload(board, batch);
        }
        TestRunner.assertEquals(1, board.size(), "Same stroke id merges into 1 stroke");
        TestRunner.assertEquals(450, board.get(0).points().size(), "All 450 points merged");

        for (int i = 0; i < WhiteboardCodec.MAX_STROKES + 10; i++) {
            board = WhiteboardCodec.applyPayload(board, new WhiteboardCodec.StrokePayload(
                    "s-" + i, "#FFFFFF", 2, List.of(new WhiteboardCodec.Point(0.1, 0.1))));
        }
        TestRunner.assertEquals(WhiteboardCodec.MAX_STROKES, board.size(),
                "Board caps stroke count at MAX_STROKES (2000)");
    }

    private static void testWhiteboardRateLimit() {
        AtomicLong clock = new AtomicLong(50_000L);
        WhiteboardCodec.PeerRateLimiter limiter =
                new WhiteboardCodec.PeerRateLimiter(60, 1000L, clock::get);

        for (int i = 0; i < 60; i++) {
            TestRunner.assertTrue(limiter.allow("alice"), "60 msgs/sec allowed (#" + i + ")");
        }
        TestRunner.assertFalse(limiter.allow("alice"), "61st msg in 1 second must be rate-limited");
        TestRunner.assertTrue(limiter.allow("bob"), "Per-peer limit must not block bob");

        clock.addAndGet(1001L);
        TestRunner.assertTrue(limiter.allow("alice"), "Window expires after 1000 ms");
    }

    private static void testCodePadLwwResolution() {
        CodePadCodec.CodePadState local = new CodePadCodec.CodePadState(5L, "local v5", "Java");

        // Higher rev wins.
        CodePadCodec.ResolveResult higher = CodePadCodec.resolve(
                local, new CodePadCodec.CodePadState(6L, "remote v6", "Python"), "alice", "bob");
        TestRunner.assertTrue(higher.accepted(), "Higher remote revision wins");
        TestRunner.assertEquals("remote v6", higher.state().content(), "Content updated");
        TestRunner.assertEquals("Python", higher.state().language(), "Language updated");

        // Lower rev rejected.
        CodePadCodec.ResolveResult lower = CodePadCodec.resolve(
                local, new CodePadCodec.CodePadState(4L, "stale v4", "Text"), "zoe", "alice");
        TestRunner.assertFalse(lower.accepted(), "Lower remote revision rejected");
        TestRunner.assertEquals("local v5", lower.state().content(), "Local kept");

        // Equal rev: deterministic tie-break by username (zoe > bob, alice < bob).
        CodePadCodec.ResolveResult tieWin = CodePadCodec.resolve(
                local, new CodePadCodec.CodePadState(5L, "zoe v5", "Java"), "zoe", "bob");
        TestRunner.assertTrue(tieWin.accepted(), "Equal rev with remoteUser > localUser wins");

        CodePadCodec.ResolveResult tieLose = CodePadCodec.resolve(
                local, new CodePadCodec.CodePadState(5L, "alice v5", "Java"), "alice", "bob");
        TestRunner.assertFalse(tieLose.accepted(), "Equal rev with remoteUser < localUser loses");

        // Monotonic local rev computation.
        TestRunner.assertEquals(11L, CodePadCodec.nextLocalRev(5L, 10L),
                "nextLocalRev uses max(local, remote) + 1");
    }

    private static void testEncryptedWhiteboardAndCodePadRoundTrips() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");
        String room = "study-group";

        bob.processIncoming(alice.createHello(room));
        alice.processIncoming(bob.createHello(room));

        WhiteboardCodec.StrokePayload stroke = new WhiteboardCodec.StrokePayload(
                "stroke-abc",
                "#EF4444",
                5,
                List.of(new WhiteboardCodec.Point(0.25, 0.75)));
        Envelope wbEnv = alice.encryptWhiteboard(room, stroke, List.of("alice", "bob"));
        Envelope wbParsed = Envelope.fromPayload(wbEnv.toPayload());
        E2eeSession.IncomingResult wbRes = bob.processIncoming(wbParsed);
        TestRunner.assertTrue(wbRes instanceof E2eeSession.WhiteboardMessage,
                "Bob decrypts signed whiteboard envelope");
        TestRunner.assertEquals(stroke, ((E2eeSession.WhiteboardMessage) wbRes).payload(),
                "Decrypted whiteboard payload matches");

        // Replay must be dropped.
        TestRunner.assertTrue(bob.processIncoming(wbParsed) instanceof E2eeSession.Dropped,
                "Replayed whiteboard envelope dropped");

        CodePadCodec.CodePadState pad = new CodePadCodec.CodePadState(2L, "System.out.println(42);", "Java");
        Envelope cpEnv = alice.encryptCodePad(room, pad, List.of("alice", "bob"));
        Envelope cpParsed = Envelope.fromPayload(cpEnv.toPayload());
        E2eeSession.IncomingResult cpRes = bob.processIncoming(cpParsed);
        TestRunner.assertTrue(cpRes instanceof E2eeSession.CodePadMessage,
                "Bob decrypts signed codepad envelope");
        TestRunner.assertEquals(pad, ((E2eeSession.CodePadMessage) cpRes).state(),
                "Decrypted codepad state matches");
    }

    private static byte[] rawStrokeBytes(
            String id, String color, int width, int pointCount, double x, double y) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(baos);
        out.writeByte(WhiteboardCodec.PAYLOAD_VERSION);
        out.writeByte(WhiteboardCodec.OP_STROKE);
        out.writeUTF(id);
        out.writeUTF(color);
        out.writeInt(width);
        out.writeInt(pointCount);
        for (int i = 0; i < pointCount; i++) {
            out.writeDouble(x);
            out.writeDouble(y);
        }
        out.flush();
        return baos.toByteArray();
    }

    private static byte[] rawCodePadBytes(long rev, String language, String content) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(baos);
        out.writeByte(CodePadCodec.PAYLOAD_VERSION);
        out.writeLong(rev);
        out.writeUTF(language);
        byte[] utf8 = content.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        out.writeInt(utf8.length);
        out.write(utf8);
        out.flush();
        return baos.toByteArray();
    }
}
