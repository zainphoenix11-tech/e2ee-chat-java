package com.e2ee.test;

import com.e2ee.client.ChatClient;
import com.e2ee.client.ChatClientListener;
import com.e2ee.common.Control;
import com.e2ee.common.Envelope;
import com.e2ee.common.FrameIO;
import com.e2ee.server.ChatServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Phase J1 tests: binary framing, envelope/control serialization, blind relay rules,
 * room capacities, invalid/oversize drops, byte-identical forwarding, presence, and reconnect.
 */
public final class PhaseJ1Tests {

    private PhaseJ1Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J1: envelope and control serialization + signature input determinism",
                PhaseJ1Tests::testWireSerialization);
        runner.run("J1: delivery and no echo over real sockets",
                PhaseJ1Tests::testDeliveryAndNoEcho);
        runner.run("J1: room isolation",
                PhaseJ1Tests::testRoomIsolation);
        runner.run("J1: 7th group join rejected, 3rd dm join rejected, 41st room join rejected",
                PhaseJ1Tests::testRoomAndConnectionLimits);
        runner.run("J1: invalid and oversize frames dropped silently",
                PhaseJ1Tests::testInvalidAndOversizeFramesDropped);
        runner.run("J1: byte-identical envelope forwarding",
                PhaseJ1Tests::testByteIdenticalForwarding);
        runner.run("J1: presence on join, leave, and disconnect",
                PhaseJ1Tests::testPresenceLifecycle);
        runner.run("J1: ChatClient listener callbacks and auto-reconnect backoff",
                PhaseJ1Tests::testChatClientAndReconnect);
    }

    private static void testWireSerialization() throws Exception {
        Map<String, byte[]> keys = new LinkedHashMap<>();
        keys.put("zoe", new byte[] {9, 8, 7});
        keys.put("alice", new byte[] {1, 2, 3});

        Envelope env1 = new Envelope(
                Envelope.VERSION,
                "text",
                "general",
                "alice",
                1700000000000L,
                0L,
                new byte[] {10, 11, 12},
                "hello-bytes".getBytes(StandardCharsets.UTF_8),
                keys,
                new byte[] {55, 66},
                new byte[] {77, 88, 99});

        Envelope env2 = new Envelope(
                Envelope.VERSION,
                "text",
                "general",
                "alice",
                1700000000000L,
                0L,
                new byte[] {10, 11, 12},
                "hello-bytes".getBytes(StandardCharsets.UTF_8),
                Map.of("alice", new byte[] {1, 2, 3}, "zoe", new byte[] {9, 8, 7}),
                new byte[] {1, 1, 1},
                new byte[] {2, 2, 2, 2});

        TestRunner.assertArrayEquals(
                env1.signatureInputBytes(),
                env2.signatureInputBytes(),
                "Signature input must be deterministic regardless of map insertion order, sig, or pad");

        byte[] payload = env1.toPayload();
        Envelope.RoutingHeader header = Envelope.parseRoutingHeader(payload);
        TestRunner.assertNotNull(header, "Routing header should parse");
        TestRunner.assertEquals(Envelope.VERSION, header.version(), "Version");
        TestRunner.assertEquals("text", header.type(), "Type");
        TestRunner.assertEquals("general", header.roomId(), "RoomId");
        TestRunner.assertEquals("alice", header.from(), "From");

        Envelope parsed = Envelope.fromPayload(payload);
        TestRunner.assertEquals("general", parsed.getRoomId(), "Parsed roomId");
        TestRunner.assertEquals("alice", parsed.getFrom(), "Parsed from");
        TestRunner.assertEquals(1700000000000L, parsed.getTs(), "Parsed ts");
        TestRunner.assertArrayEquals(env1.getIv(), parsed.getIv(), "Parsed iv");
        TestRunner.assertArrayEquals(env1.getCt(), parsed.getCt(), "Parsed ct");
        TestRunner.assertArrayEquals(env1.getSig(), parsed.getSig(), "Parsed sig");
        TestRunner.assertArrayEquals(env1.getPad(), parsed.getPad(), "Parsed pad");
        TestRunner.assertArrayEquals(
                new byte[] {1, 2, 3}, parsed.getWrappedKeys().get("alice"), "Wrapped key alice");
        TestRunner.assertArrayEquals(
                new byte[] {9, 8, 7}, parsed.getWrappedKeys().get("zoe"), "Wrapped key zoe");

        Control presence = Control.presence("general", List.of("alice", "bob"));
        Control parsedControl = Control.fromPayload(presence.toPayload());
        TestRunner.assertEquals(Control.OP_PRESENCE, parsedControl.getOp(), "Control op");
        TestRunner.assertEquals("general", parsedControl.get("roomId"), "Control roomId");
        TestRunner.assertEquals(List.of("alice", "bob"), parsedControl.getPresenceUsers(), "Control users");
    }

    private static void testDeliveryAndNoEcho() throws Exception {
        try (ChatServer server = new ChatServer(0)) {
            server.startBackground();
            int port = server.getPort();

            try (RawPeer alice = new RawPeer(port);
                 RawPeer bob = new RawPeer(port)) {
                alice.join("room1", "alice");
                awaitPresence(alice, "room1");
                bob.join("room1", "bob");
                awaitPresence(alice, "room1");
                awaitPresence(bob, "room1");

                Envelope msg1 = textEnvelope("room1", "alice", "hi bob");
                alice.send(msg1.toPayload());

                Envelope receivedByBob = Envelope.fromPayload(bob.nextEnvelope(3000));
                TestRunner.assertEquals("alice", receivedByBob.getFrom(), "Sender must be alice");
                TestRunner.assertEquals("hi bob",
                        new String(receivedByBob.getCt(), StandardCharsets.UTF_8),
                        "Message body");

                // Bob replies; the very first envelope Alice receives must be Bob's reply, never her own msg1.
                Envelope msg2 = textEnvelope("room1", "bob", "hi alice");
                bob.send(msg2.toPayload());

                Envelope receivedByAlice = Envelope.fromPayload(alice.nextEnvelope(3000));
                TestRunner.assertEquals("bob", receivedByAlice.getFrom(), "Alice must not receive echo of msg1");
                TestRunner.assertEquals("hi alice",
                        new String(receivedByAlice.getCt(), StandardCharsets.UTF_8),
                        "Alice receives Bob's reply");
            }
        }
    }

    private static void testRoomIsolation() throws Exception {
        try (ChatServer server = new ChatServer(0)) {
            server.startBackground();
            int port = server.getPort();

            try (RawPeer alice = new RawPeer(port);
                 RawPeer bob = new RawPeer(port);
                 RawPeer carol = new RawPeer(port);
                 RawPeer dave = new RawPeer(port)) {
                alice.join("roomA", "alice");
                bob.join("roomA", "bob");
                carol.join("roomB", "carol");
                dave.join("roomB", "dave");
                awaitPresenceContaining(bob, "roomA", List.of("alice", "bob"));
                awaitPresenceContaining(carol, "roomB", List.of("carol", "dave"));

                alice.send(textEnvelope("roomA", "alice", "secret-for-A").toPayload());
                Envelope bobEnv = Envelope.fromPayload(bob.nextEnvelope(3000));
                TestRunner.assertEquals("secret-for-A",
                        new String(bobEnv.getCt(), StandardCharsets.UTF_8),
                        "Bob in roomA should receive message");

                // Dave sends in roomB; Carol's first envelope must be Dave's, not Alice's roomA message.
                dave.send(textEnvelope("roomB", "dave", "roomB-only").toPayload());
                Envelope carolEnv = Envelope.fromPayload(carol.nextEnvelope(3000));
                TestRunner.assertEquals("roomB", carolEnv.getRoomId(), "Carol should only receive roomB frames");
                TestRunner.assertEquals("roomB-only",
                        new String(carolEnv.getCt(), StandardCharsets.UTF_8),
                        "Carol receives Dave's roomB message");
            }
        }
    }

    private static void testRoomAndConnectionLimits() throws Exception {
        try (ChatServer server = new ChatServer(0)) {
            server.startBackground();
            int port = server.getPort();

            // Group room limit: 6 allowed, 7th rejected.
            List<RawPeer> peers = new ArrayList<>();
            try {
                for (int i = 1; i <= 6; i++) {
                    RawPeer p = new RawPeer(port);
                    peers.add(p);
                    p.join("group6", "u" + i);
                    awaitPresenceContaining(p, "group6", List.of("u" + i));
                }

                RawPeer seventh = new RawPeer(port);
                peers.add(seventh);
                seventh.join("group6", "u7");
                Control err = seventh.nextError(3000);
                TestRunner.assertEquals("room-full", err.get("reason"), "7th join should get room-full");
                TestRunner.assertEquals("group6", err.get("roomId"), "Error roomId");
                TestRunner.assertEquals(6L, server.getRegistry().getMemberCount("group6"), "Room stays at 6");

                // Reserved dm: room limit: 2 allowed, 3rd rejected.
                RawPeer dm1 = new RawPeer(port);
                RawPeer dm2 = new RawPeer(port);
                RawPeer dm3 = new RawPeer(port);
                peers.add(dm1);
                peers.add(dm2);
                peers.add(dm3);
                dm1.join("dm:alice:bob", "alice");
                awaitPresenceContaining(dm1, "dm:alice:bob", List.of("alice"));
                dm2.join("dm:alice:bob", "bob");
                awaitPresenceContaining(dm2, "dm:alice:bob", List.of("alice", "bob"));
                dm3.join("dm:alice:bob", "eve");
                Control dmErr = dm3.nextError(3000);
                TestRunner.assertEquals("room-full", dmErr.get("reason"), "3rd dm join should get room-full");

                // 40-room per-connection limit: 41st rejected.
                RawPeer multi = new RawPeer(port);
                peers.add(multi);
                for (int r = 1; r <= 40; r++) {
                    String room = "r-" + r;
                    multi.join(room, "multi");
                    awaitPresence(multi, room);
                }
                multi.join("r-41", "multi");
                Control capErr = multi.nextError(3000);
                TestRunner.assertEquals("too-many-rooms", capErr.get("reason"), "41st room should fail");
            } finally {
                for (RawPeer p : peers) {
                    p.close();
                }
            }
        }
    }

    private static void testInvalidAndOversizeFramesDropped() throws Exception {
        try (ChatServer server = new ChatServer(0)) {
            server.startBackground();
            int port = server.getPort();

            try (RawPeer alice = new RawPeer(port);
                 RawPeer bob = new RawPeer(port)) {
                alice.join("safe-room", "alice");
                bob.join("safe-room", "bob");
                awaitPresenceContaining(bob, "safe-room", List.of("alice", "bob"));

                // 1) Invalid frame type byte 0x7F
                alice.send(new byte[] {0x7F, 1, 2, 3});
                // 2) Truncated envelope payload
                alice.send(new byte[] {FrameIO.FRAME_ENVELOPE, 1, 0, 4});
                // 3) Unknown envelope version
                alice.send(new byte[] {FrameIO.FRAME_ENVELOPE, 99, 0, 4, 't', 'e', 's', 't'});
                // 4) Malformed control frame
                alice.send(new byte[] {FrameIO.FRAME_CONTROL, 0, 1, 'X'});
                // 5) Envelope for a room Alice hasn't joined
                alice.send(textEnvelope("unjoined-room", "alice", "nope").toPayload());

                // 6) Oversize frame on a separate raw socket (65537 bytes > 64 KiB)
                try (Socket rogue = new Socket("127.0.0.1", port)) {
                    OutputStream out = rogue.getOutputStream();
                    int oversize = FrameIO.MAX_FRAME_BYTES + 1;
                    out.write((oversize >>> 24) & 0xFF);
                    out.write((oversize >>> 16) & 0xFF);
                    out.write((oversize >>> 8) & 0xFF);
                    out.write(oversize & 0xFF);
                    byte[] junk = new byte[4096];
                    int remaining = oversize;
                    while (remaining > 0) {
                        int chunk = Math.min(remaining, junk.length);
                        out.write(junk, 0, chunk);
                        remaining -= chunk;
                    }
                    out.flush();
                }

                // Now Alice sends a valid envelope; it must be the first envelope Bob receives.
                alice.send(textEnvelope("safe-room", "alice", "still-working").toPayload());
                Envelope valid = Envelope.fromPayload(bob.nextEnvelope(3000));
                TestRunner.assertEquals("still-working",
                        new String(valid.getCt(), StandardCharsets.UTF_8),
                        "Valid message after invalid/oversize frames must deliver cleanly");
            }
        }
    }

    private static void testByteIdenticalForwarding() throws Exception {
        try (ChatServer server = new ChatServer(0)) {
            server.startBackground();
            int port = server.getPort();

            try (RawPeer alice = new RawPeer(port);
                 RawPeer bob = new RawPeer(port)) {
                alice.join("raw-room", "alice");
                bob.join("raw-room", "bob");
                awaitPresenceContaining(bob, "raw-room", List.of("alice", "bob"));

                byte[] arbitraryIv = new byte[] {(byte) 0xFF, 0x00, (byte) 0x80, 0x13, 0x37};
                byte[] arbitraryCt = new byte[] {(byte) 0xFE, (byte) 0xED, (byte) 0xFA, (byte) 0xCE, 0x01};
                byte[] arbitrarySig = new byte[] {0x30, 0x45, 0x02, 0x20, (byte) 0xAB};
                byte[] arbitraryPad = new byte[] {0x00, 0x00, 0x00, (byte) 0x99};
                Envelope env = new Envelope(
                        Envelope.VERSION,
                        "text",
                        "raw-room",
                        "alice",
                        123456789L,
                        999999999L,
                        arbitraryIv,
                        arbitraryCt,
                        Map.of("bob", new byte[] {4, 5, 6, (byte) 0xAA}),
                        arbitrarySig,
                        arbitraryPad);

                byte[] rawSent = env.toPayload();
                alice.send(rawSent);

                byte[] rawReceived = bob.nextEnvelope(3000);
                TestRunner.assertArrayEquals(rawSent, rawReceived,
                        "Relay must forward the exact original envelope bytes unchanged");
            }
        }
    }

    private static void testPresenceLifecycle() throws Exception {
        try (ChatServer server = new ChatServer(0)) {
            server.startBackground();
            int port = server.getPort();

            try (RawPeer alice = new RawPeer(port);
                 RawPeer bob = new RawPeer(port)) {
                RawPeer carol = new RawPeer(port);
                try {
                    alice.join("lobby", "alice");
                    Control p1 = awaitPresence(alice, "lobby");
                    TestRunner.assertEquals(List.of("alice"), p1.getPresenceUsers(), "Only alice");

                    bob.join("lobby", "bob");
                    Control p2 = awaitPresenceContaining(alice, "lobby", List.of("alice", "bob"));
                    TestRunner.assertEquals(List.of("alice", "bob"), p2.getPresenceUsers(), "Alice and bob");

                    carol.join("lobby", "carol");
                    Control p3 = awaitPresenceContaining(alice, "lobby", List.of("alice", "bob", "carol"));
                    TestRunner.assertEquals(List.of("alice", "bob", "carol"), p3.getPresenceUsers(), "All three");

                    // Bob leaves explicitly.
                    bob.leave("lobby");
                    Control pAfterLeave = awaitPresence(alice, "lobby");
                    TestRunner.assertEquals(List.of("alice", "carol"), pAfterLeave.getPresenceUsers(),
                            "Bob removed on LEAVE");

                    // Carol disconnects abruptly by closing her socket.
                    carol.close();
                    Control pAfterDisconnect = awaitPresence(alice, "lobby");
                    TestRunner.assertEquals(List.of("alice"), pAfterDisconnect.getPresenceUsers(),
                            "Carol removed on disconnect");
                } finally {
                    carol.close();
                }
            }
        }
    }

    private static void testChatClientAndReconnect() throws Exception {
        TestRunner.assertTrue(
                Arrays.equals(new long[] {1_000L, 2_000L, 4_000L, 8_000L, 15_000L},
                        ChatClient.DEFAULT_RECONNECT_BACKOFF_MS),
                "Default reconnect backoff must be 1, 2, 4, 8, 15 seconds");

        int port;
        ChatServer server1 = new ChatServer(0);
        server1.startBackground();
        port = server1.getPort();

        CountDownLatch firstConnected = new CountDownLatch(1);
        CountDownLatch disconnectedLatch = new CountDownLatch(1);
        CountDownLatch reconnectingLatch = new CountDownLatch(1);
        CountDownLatch secondConnected = new CountDownLatch(1);
        BlockingQueue<Envelope> received = new LinkedBlockingQueue<>();

        try (ChatClient alice = new ChatClient("127.0.0.1", port, "alice", new long[] {50L, 100L})) {
            alice.addListener(new ChatClientListener() {
                private int connects;

                @Override
                public void onConnected() {
                    connects++;
                    if (connects == 1) {
                        firstConnected.countDown();
                    } else if (connects >= 2) {
                        secondConnected.countDown();
                    }
                }

                @Override
                public void onDisconnected(String reason) {
                    disconnectedLatch.countDown();
                }

                @Override
                public void onReconnecting(int attempt, long delayMs) {
                    reconnectingLatch.countDown();
                }

                @Override
                public void onEnvelope(Envelope envelope, byte[] rawPayload) {
                    received.offer(envelope);
                }
            });

            alice.joinRoom("rejoin-room");
            alice.connect();
            TestRunner.assertTrue(firstConnected.await(3, TimeUnit.SECONDS), "Initial connect");

            // Drop server1, then start server2 on the same port so Alice auto-reconnects and rejoins.
            server1.close();
            TestRunner.assertTrue(disconnectedLatch.await(3, TimeUnit.SECONDS), "Disconnect callback");
            TestRunner.assertTrue(reconnectingLatch.await(3, TimeUnit.SECONDS), "Reconnecting callback");

            try (ChatServer server2 = new ChatServer(port)) {
                server2.startBackground();
                TestRunner.assertTrue(secondConnected.await(5, TimeUnit.SECONDS), "Reconnected to server2");

                try (RawPeer bob = new RawPeer(port)) {
                    bob.join("rejoin-room", "bob");
                    awaitPresenceContaining(bob, "rejoin-room", List.of("alice", "bob"));
                    bob.send(textEnvelope("rejoin-room", "bob", "welcome-back").toPayload());
                    Envelope msg = received.poll(3, TimeUnit.SECONDS);
                    TestRunner.assertNotNull(msg, "Alice should receive messages after auto-rejoin");
                    TestRunner.assertEquals("welcome-back",
                            new String(msg.getCt(), StandardCharsets.UTF_8),
                            "Reconnected payload");
                }
            }
        } finally {
            server1.close();
        }
    }

    private static Envelope textEnvelope(String roomId, String from, String body) {
        return new Envelope(
                Envelope.VERSION,
                "text",
                roomId,
                from,
                System.currentTimeMillis(),
                0L,
                new byte[0],
                body.getBytes(StandardCharsets.UTF_8),
                Map.of(),
                new byte[0],
                new byte[0]);
    }

    private static Control awaitPresence(RawPeer peer, String roomId) throws Exception {
        long deadline = System.currentTimeMillis() + 3000;
        while (System.currentTimeMillis() < deadline) {
            Control c = peer.nextControl(3000);
            if (Control.OP_PRESENCE.equals(c.getOp()) && roomId.equals(c.get("roomId"))) {
                return c;
            }
        }
        throw new AssertionError("Timed out waiting for PRESENCE in " + roomId);
    }

    private static Control awaitPresenceContaining(RawPeer peer, String roomId, List<String> expectedUsers)
            throws Exception {
        long deadline = System.currentTimeMillis() + 3000;
        while (System.currentTimeMillis() < deadline) {
            Control c = awaitPresence(peer, roomId);
            if (c.getPresenceUsers().containsAll(expectedUsers)) {
                return c;
            }
        }
        throw new AssertionError("Timed out waiting for presence users " + expectedUsers + " in " + roomId);
    }

    /**
     * Minimal synchronous socket wrapper for deterministic protocol-level assertions.
     */
    private static final class RawPeer implements AutoCloseable {
        private final Socket socket;
        private final OutputStream out;
        private final BlockingQueue<byte[]> envelopes = new LinkedBlockingQueue<>();
        private final BlockingQueue<Control> controls = new LinkedBlockingQueue<>();
        private final Thread reader;

        RawPeer(int port) throws IOException {
            this.socket = new Socket("127.0.0.1", port);
            this.socket.setTcpNoDelay(true);
            this.out = socket.getOutputStream();
            InputStream in = socket.getInputStream();
            this.reader = new Thread(() -> {
                try {
                    while (!socket.isClosed()) {
                        byte[] payload = FrameIO.readFrame(in);
                        if (payload == null) {
                            break;
                        }
                        if (payload[0] == FrameIO.FRAME_CONTROL) {
                            controls.offer(Control.fromPayload(payload));
                        } else if (payload[0] == FrameIO.FRAME_ENVELOPE) {
                            envelopes.offer(payload);
                        }
                    }
                } catch (IOException ignored) {
                    // Closed.
                }
            }, "test-raw-peer");
            this.reader.setDaemon(true);
            this.reader.start();
        }

        void join(String roomId, String name) throws IOException {
            send(Control.join(roomId, name).toPayload());
        }

        void leave(String roomId) throws IOException {
            send(Control.leave(roomId).toPayload());
        }

        synchronized void send(byte[] payload) throws IOException {
            FrameIO.writeFrame(out, payload);
        }

        byte[] nextEnvelope(long timeoutMs) throws InterruptedException {
            byte[] p = envelopes.poll(timeoutMs, TimeUnit.MILLISECONDS);
            if (p == null) {
                throw new AssertionError("Timed out waiting for envelope");
            }
            return p;
        }

        Control nextControl(long timeoutMs) throws InterruptedException {
            Control c = controls.poll(timeoutMs, TimeUnit.MILLISECONDS);
            if (c == null) {
                throw new AssertionError("Timed out waiting for control frame");
            }
            return c;
        }

        Control nextError(long timeoutMs) throws InterruptedException {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                Control c = nextControl(timeoutMs);
                if (Control.OP_ERROR.equals(c.getOp())) {
                    return c;
                }
            }
            throw new AssertionError("Timed out waiting for ERROR control frame");
        }

        @Override
        public void close() {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Best-effort close.
            }
        }
    }
}
