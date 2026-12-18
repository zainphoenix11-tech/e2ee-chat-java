package com.e2ee.test;

import com.e2ee.client.ChatClient;
import com.e2ee.client.ChatClientListener;
import com.e2ee.client.CodePadCodec;
import com.e2ee.client.DummyTrafficScheduler;
import com.e2ee.client.E2eeSession;
import com.e2ee.client.FileTransferManager;
import com.e2ee.client.P2PPeerTransport;
import com.e2ee.client.WhiteboardCodec;
import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.ui.TrafficMonitorPanel;
import com.e2ee.common.Envelope;
import com.e2ee.common.FileTransferProtocol;
import com.e2ee.common.PaddingHelper;
import com.e2ee.crypto.Signing;
import com.e2ee.server.ChatServer;

import javax.crypto.SecretKey;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Phase J9 tests: Traffic Padding (Spec 3.5) — fixed 8192-byte envelopes across all types and
 * max 6-member rooms, dummy traffic generation and signature-first drop, splitting/reassembly of
 * oversized text/codepad/file-chunk payloads, scheduler idle timing, settings persistence,
 * TrafficMonitorPanel metrics, and padded P2P LAN round trips.
 */
public final class PhaseJ9Tests {

    private PhaseJ9Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J9: all padded frames are fixed 8192 bytes with valid ECDSA signatures",
                PhaseJ9Tests::testAllPaddedFramesSameSize);
        runner.run("J9: dummy frames verified first, never displayed, and dropped on replay/tamper",
                PhaseJ9Tests::testDummiesVerifiedAndNeverDisplayed);
        runner.run("J9: oversized text, codepad, and file-chunk payloads split across 8192-byte frames",
                PhaseJ9Tests::testPayloadSplittingAndOutOfOrderReassembly);
        runner.run("J9: DummyTrafficScheduler idle timing, real-traffic deferral, and executor",
                PhaseJ9Tests::testDummyTrafficScheduler);
        runner.run("J9: TrafficMonitorPanel stats, vault settings, and padded P2P round trip",
                PhaseJ9Tests::testMonitorPanelSettingsAndPaddedP2p);
    }

    private static void testAllPaddedFramesSameSize() throws Exception {
        // 6-member group room (sender + 5 peers) to verify all wrappedKeys fit in 8192 bytes.
        List<E2eeSession> peers = new ArrayList<>();
        List<String> memberIds = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            String name = "member_" + i;
            E2eeSession s = new E2eeSession(name);
            s.setTrafficPaddingEnabled(true);
            peers.add(s);
            memberIds.add(name);
        }
        E2eeSession alice = peers.get(0);
        E2eeSession bob = peers.get(1);
        String room = "room-max-6";

        // Padded hello exchange.
        for (int i = 0; i < peers.size(); i++) {
            Envelope hello = peers.get(i).createHello(room);
            TestRunner.assertEquals(
                    PaddingHelper.FIXED_ENVELOPE_BYTES,
                    hello.toPayload().length,
                    "Padded hello must be exactly 8192 bytes");
            for (int j = 0; j < peers.size(); j++) {
                if (i != j) {
                    peers.get(j).processIncoming(Envelope.fromPayload(hello.toPayload()));
                }
            }
        }

        // Short text, medium text, whiteboard, codepad, and dummy must all serialize to 8192 bytes.
        List<Envelope> frames = new ArrayList<>();
        frames.addAll(alice.encryptTextFrames(room, "hi", memberIds, 0L));
        frames.addAll(alice.encryptTextFrames(room, "A".repeat(1500), memberIds, 0L));
        frames.addAll(alice.encryptWhiteboardFrames(
                room,
                new WhiteboardCodec.StrokePayload(
                        "s1", "#3B82F6", 4, List.of(new WhiteboardCodec.Point(0.2, 0.8))),
                memberIds));
        frames.addAll(alice.encryptCodePadFrames(
                room, new CodePadCodec.CodePadState(1L, "int x = 42;", "Java"), memberIds));
        frames.add(alice.encryptDummy(room, memberIds));

        for (Envelope env : frames) {
            byte[] wire = env.toPayload();
            TestRunner.assertEquals(
                    PaddingHelper.FIXED_ENVELOPE_BYTES,
                    wire.length,
                    "Padded envelope type=" + env.getType() + " must be exactly 8192 bytes");
            Envelope reparsed = Envelope.fromPayload(wire);
            TestRunner.assertTrue(
                    Signing.verifyEnvelope(reparsed, alice.getEcdsaKeyPair().getPublic()),
                    "ECDSA signature must remain valid after padding");
        }

        // Bob decrypts all real messages cleanly and drops dummy.
        TestRunner.assertTrue(
                bob.processIncoming(Envelope.fromPayload(frames.get(0).toPayload()))
                        instanceof E2eeSession.TextMessage m0 && "hi".equals(m0.text()),
                "Bob decrypts short padded text");
        TestRunner.assertTrue(
                bob.processIncoming(Envelope.fromPayload(frames.get(1).toPayload()))
                        instanceof E2eeSession.TextMessage m1 && m1.text().length() == 1500,
                "Bob decrypts medium padded text");
        TestRunner.assertTrue(
                bob.processIncoming(Envelope.fromPayload(frames.get(2).toPayload()))
                        instanceof E2eeSession.WhiteboardMessage,
                "Bob decrypts padded whiteboard");
        TestRunner.assertTrue(
                bob.processIncoming(Envelope.fromPayload(frames.get(3).toPayload()))
                        instanceof E2eeSession.CodePadMessage,
                "Bob decrypts padded codepad");
        TestRunner.assertTrue(
                bob.processIncoming(Envelope.fromPayload(frames.get(4).toPayload()))
                        instanceof E2eeSession.DummyDropped,
                "Bob drops padded dummy");
    }

    private static void testDummiesVerifiedAndNeverDisplayed() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");
        alice.setTrafficPaddingEnabled(true);
        bob.setTrafficPaddingEnabled(true);
        String room = "lobby";

        bob.processIncoming(alice.createHello(room));
        alice.processIncoming(bob.createHello(room));

        // 1. Valid dummy dropped after signature verification.
        Envelope dummy = alice.encryptDummy(room, List.of("alice", "bob"));
        TestRunner.assertEquals(
                PaddingHelper.FIXED_ENVELOPE_BYTES, dummy.toPayload().length, "Dummy frame is 8192 bytes");
        E2eeSession.IncomingResult res1 = bob.processIncoming(Envelope.fromPayload(dummy.toPayload()));
        TestRunner.assertTrue(res1 instanceof E2eeSession.DummyDropped, "Valid dummy returns DummyDropped");

        // 2. Replayed dummy is rejected as replay.
        E2eeSession.IncomingResult replayRes = bob.processIncoming(Envelope.fromPayload(dummy.toPayload()));
        TestRunner.assertTrue(
                replayRes instanceof E2eeSession.Dropped d && "replay".equals(d.reason()),
                "Replayed dummy must be rejected");

        // 3. Tampered dummy is rejected as invalid-signature BEFORE dummy drop.
        Envelope dummy2 = alice.encryptDummy(room, List.of("alice", "bob"));
        byte[] badCt = dummy2.getCt();
        badCt[0] ^= 0x55;
        Envelope tamperedDummy = new Envelope(
                dummy2.getVersion(), dummy2.getType(), dummy2.getRoomId(), dummy2.getFrom(),
                dummy2.getTs(), dummy2.getExpiresAt(), dummy2.getIv(), badCt,
                dummy2.getWrappedKeys(), dummy2.getSig(), dummy2.getPad());
        E2eeSession.IncomingResult tamperRes = bob.processIncoming(tamperedDummy);
        TestRunner.assertTrue(
                tamperRes instanceof E2eeSession.Dropped d && "invalid-signature".equals(d.reason()),
                "Tampered dummy must fail ECDSA signature check first");

        // 4. Socket round trip: dummies never turn into TextMessages on receiver.
        try (ChatServer server = new ChatServer(0)) {
            server.startBackground();
            int port = server.getPort();
            try (ChatClient clientA = new ChatClient("127.0.0.1", port, "alice");
                 ChatClient clientB = new ChatClient("127.0.0.1", port, "bob")) {
                BlockingQueue<E2eeSession.TextMessage> bobTexts = new LinkedBlockingQueue<>();
                AtomicInteger bobDummyDrops = new AtomicInteger();
                CountDownLatch bJoined = new CountDownLatch(1);

                clientB.addListener(new ChatClientListener() {
                    @Override
                    public void onConnected() {
                        bJoined.countDown();
                    }

                    @Override
                    public void onEnvelope(Envelope envelope, byte[] rawPayload) {
                        TestRunner.assertEquals(
                                PaddingHelper.FIXED_ENVELOPE_BYTES,
                                rawPayload.length,
                                "All socket envelopes received by Bob must be 8192 bytes");
                        E2eeSession.IncomingResult r = bob.processIncoming(envelope);
                        if (r instanceof E2eeSession.DummyDropped) {
                            bobDummyDrops.incrementAndGet();
                        } else if (r instanceof E2eeSession.TextMessage txt) {
                            bobTexts.add(txt);
                        }
                    }
                });

                clientA.joinRoom(room);
                clientB.joinRoom(room);
                clientA.connect();
                clientB.connect();
                TestRunner.assertTrue(bJoined.await(5, TimeUnit.SECONDS), "Bob connected");

                Thread.sleep(150);
                clientA.sendEnvelope(alice.encryptDummy(room, List.of("alice", "bob")));
                clientA.sendEnvelope(alice.encryptDummy(room, List.of("alice", "bob")));
                for (Envelope env : alice.encryptTextFrames(room, "real message", List.of("alice", "bob"), 0L)) {
                    clientA.sendEnvelope(env);
                }

                E2eeSession.TextMessage got = bobTexts.poll(5, TimeUnit.SECONDS);
                TestRunner.assertNotNull(got, "Bob must receive real text message");
                TestRunner.assertEquals("real message", got.text(), "Real text matches");
                TestRunner.assertEquals(2, bobDummyDrops.get(), "Both dummy frames silently dropped");
                TestRunner.assertTrue(bobTexts.isEmpty(), "No dummy frames surfaced as chat messages");
            }
        }
    }

    private static void testPayloadSplittingAndOutOfOrderReassembly() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");
        alice.setTrafficPaddingEnabled(true);
        bob.setTrafficPaddingEnabled(true);
        String dmRoom = Envelope.getDmRoomId("alice", "bob");

        bob.processIncoming(alice.createHello(dmRoom));
        alice.processIncoming(bob.createHello(dmRoom));

        // 1. Oversized 20 KB text splits into multiple 8192-byte envelopes and reassembles out of order.
        String longText = "0123456789abcdef".repeat(1280); // 20,480 chars
        List<Envelope> textFrames = alice.encryptTextFrames(
                dmRoom, longText, List.of("alice", "bob"), 0L);
        TestRunner.assertTrue(textFrames.size() >= 3, "20 KB text must split across >= 3 frames");
        for (Envelope env : textFrames) {
            TestRunner.assertEquals(
                    PaddingHelper.FIXED_ENVELOPE_BYTES,
                    env.toPayload().length,
                    "Every split text frame must be 8192 bytes");
        }

        List<Envelope> reversed = new ArrayList<>(textFrames);
        Collections.reverse(reversed);
        E2eeSession.IncomingResult finalTextRes = null;
        for (int i = 0; i < reversed.size(); i++) {
            E2eeSession.IncomingResult res =
                    bob.processIncoming(Envelope.fromPayload(reversed.get(i).toPayload()));
            if (i < reversed.size() - 1) {
                TestRunner.assertTrue(
                        res instanceof E2eeSession.FragmentBuffered,
                        "Intermediate fragment must buffer");
            } else {
                finalTextRes = res;
            }
        }
        TestRunner.assertTrue(
                finalTextRes instanceof E2eeSession.TextMessage txt && longText.equals(txt.text()),
                "Reassembled 20 KB text matches original");

        // 2. Oversized 18 KB CodePad state splits into 8192-byte frames and reassembles cleanly.
        String bigCode = "System.out.println(\"hello\");\n".repeat(620);
        CodePadCodec.CodePadState padState = new CodePadCodec.CodePadState(7L, bigCode, "Java");
        List<Envelope> padFrames = alice.encryptCodePadFrames(
                dmRoom, padState, List.of("alice", "bob"));
        TestRunner.assertTrue(padFrames.size() >= 3, "Large codepad state splits across >= 3 frames");
        E2eeSession.IncomingResult finalPadRes = null;
        for (Envelope env : padFrames) {
            TestRunner.assertEquals(
                    PaddingHelper.FIXED_ENVELOPE_BYTES, env.toPayload().length, "CodePad frame is 8192 B");
            finalPadRes = bob.processIncoming(Envelope.fromPayload(env.toPayload()));
        }
        TestRunner.assertTrue(
                finalPadRes instanceof E2eeSession.CodePadMessage cp && padState.equals(cp.state()),
                "Reassembled CodePadState matches original");

        // 3. Encrypted 32 KiB file chunk splits into 8192-byte frames and passes FileTransferManager.
        byte[] fileBytes = new byte[40 * 1024];
        for (int i = 0; i < fileBytes.length; i++) {
            fileBytes[i] = (byte) ((i * 17 + 3) & 0xFF);
        }
        FileTransferManager.PreparedTransfer prepared =
                FileTransferManager.prepareOutgoing("padded_sample.java", fileBytes);
        FileTransferManager bobFiles = new FileTransferManager();
        FileTransferManager.IngestResult fileIngest = null;
        for (FileTransferProtocol.FileChunk chunk : prepared.chunks()) {
            List<Envelope> chunkEnvs = alice.encryptFileChunkFrames(dmRoom, "bob", chunk);
            TestRunner.assertTrue(chunkEnvs.size() >= 2 || chunk.data().length < 6000,
                    "32 KiB file chunk splits across multiple padded envelopes");
            for (Envelope env : chunkEnvs) {
                TestRunner.assertEquals(
                        PaddingHelper.FIXED_ENVELOPE_BYTES,
                        env.toPayload().length,
                        "Every padded file-chunk fragment is 8192 bytes");
                E2eeSession.IncomingResult res = bob.processIncoming(Envelope.fromPayload(env.toPayload()));
                if (res instanceof E2eeSession.FileChunkMessage fc) {
                    fileIngest = bobFiles.ingestChunk(fc.roomId(), fc.from(), fc.chunk());
                }
            }
        }
        TestRunner.assertNotNull(fileIngest, "File transfer completed");
        TestRunner.assertEquals(
                FileTransferManager.IngestStatus.COMPLETE,
                fileIngest.status(),
                "Padded split file transfer must complete SHA-256 check");
        TestRunner.assertArrayEquals(fileBytes, fileIngest.fileBytes(), "File bytes match");

        // 4. Expired split text fragment dropped immediately.
        long now = System.currentTimeMillis();
        List<Envelope> expiredFrames = alice.encryptTextFrames(
                dmRoom, "E".repeat(12_000), List.of("alice", "bob"), now - 1_000L);
        E2eeSession.IncomingResult expiredRes = bob.processIncoming(expiredFrames.get(0), now);
        TestRunner.assertTrue(
                expiredRes instanceof E2eeSession.Dropped d && "expired".equals(d.reason()),
                "Expired split envelope must be dropped");
    }

    private static void testDummyTrafficScheduler() throws Exception {
        AtomicLong clock = new AtomicLong(10_000L);
        AtomicInteger sent = new AtomicInteger();

        try (DummyTrafficScheduler scheduler = new DummyTrafficScheduler(
                sent::incrementAndGet,
                null,
                clock::get,
                3_000L,
                true,
                false)) {
            // Before 3s: nothing sent.
            clock.addAndGet(2_999L);
            TestRunner.assertFalse(scheduler.tickIfIdle(), "Should not send before idle interval");
            TestRunner.assertEquals(0, sent.get(), "No dummy sent yet");

            // Real traffic resets the idle window.
            scheduler.recordRealTraffic();
            clock.addAndGet(2_000L);
            TestRunner.assertFalse(scheduler.tickIfIdle(), "Real traffic defers dummy timer");

            // After full 3s idle from last real traffic: emits 1 dummy.
            clock.addAndGet(1_000L);
            TestRunner.assertTrue(scheduler.tickIfIdle(), "Emits dummy once idle interval elapses");
            TestRunner.assertEquals(1, sent.get(), "1 dummy emitted");
            TestRunner.assertEquals(1, scheduler.getDummiesSentCount(), "Counter incremented");

            // Disabled scheduler emits nothing.
            scheduler.setEnabled(false);
            clock.addAndGet(10_000L);
            TestRunner.assertFalse(scheduler.tickIfIdle(), "Disabled scheduler emits nothing");
        }

        // Real ScheduledExecutorService smoke check.
        CountDownLatch fired = new CountDownLatch(1);
        try (DummyTrafficScheduler bg = new DummyTrafficScheduler(
                fired::countDown, null, System::currentTimeMillis, 1_000L, true, true)) {
            TestRunner.assertTrue(bg.isEnabled(), "Background scheduler starts enabled");
            TestRunner.assertTrue(
                    fired.await(3, TimeUnit.SECONDS),
                    "ScheduledExecutorService should emit dummy when idle");
        }
    }

    private static void testMonitorPanelSettingsAndPaddedP2p() throws Exception {
        // 1. TrafficMonitorPanel metrics.
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");
        alice.setTrafficPaddingEnabled(true);
        bob.setTrafficPaddingEnabled(true);
        bob.processIncoming(alice.createHello("room1"));
        alice.processIncoming(bob.createHello("room1"));

        Envelope realEnv = alice.encryptTextFrames("room1", "monitor test", List.of("alice", "bob"), 0L)
                .get(0);
        Envelope dummyEnv = alice.encryptDummy("room1", List.of("alice", "bob"));

        TrafficMonitorPanel panel = new TrafficMonitorPanel();
        panel.recordFrame("OUT", realEnv, realEnv.toPayload().length, 1_000L);
        panel.recordFrame("OUT", dummyEnv, dummyEnv.toPayload().length, 4_000L);
        TestRunner.assertEquals(2, panel.getTotalFrames(), "2 frames recorded");
        TestRunner.assertEquals(1, panel.getDummyFrames(), "1 dummy frame recorded");
        TestRunner.assertEquals(8192, panel.getMinPayloadBytes(), "Min payload size is 8192 B");
        TestRunner.assertEquals(8192, panel.getMaxPayloadBytes(), "Max payload size is 8192 B");

        // 2. Encrypted TrafficPaddingSettings persistence in AccountStorage.
        Path tempDir = Files.createTempDirectory("e2ee-j9-vault-");
        try {
            AccountStorage storage = new AccountStorage("alice", tempDir.resolve("alice"));
            KeyPair rsa = com.e2ee.crypto.Rsa.generateKeyPair();
            KeyPair ec = Signing.generateKeyPair();
            char[] pw = "CorrectHorse99!".toCharArray();
            AccountStorage.UnlockedAccount unlocked = storage.initializeNew(pw, rsa, ec);
            SecretKey vk = unlocked.vaultKey();
            AccountStorage.TrafficPaddingSettings custom =
                    new AccountStorage.TrafficPaddingSettings(true, false, 5_000L);
            storage.saveTrafficPaddingSettings(vk, custom);
            AccountStorage.TrafficPaddingSettings loaded = storage.loadTrafficPaddingSettings(vk);
            TestRunner.assertEquals(custom, loaded, "Traffic padding settings survive encrypted save/load");
        } finally {
            com.e2ee.client.store.LocalVault.deleteDirectoryRecursively(tempDir);
        }

        // 3. Direct P2P TCP round trip with padding enabled on both peers.
        InetAddress loopback = InetAddress.getLoopbackAddress();
        try (P2PPeerTransport p2pA = new P2PPeerTransport(alice, loopback, 0);
             P2PPeerTransport p2pB = new P2PPeerTransport(bob, loopback, 0)) {
            CompletableFuture<E2eeSession.TextMessage> gotText = new CompletableFuture<>();
            AtomicInteger p2pDummyDrops = new AtomicInteger();

            p2pB.addListener(new P2PPeerTransport.Listener() {
                @Override
                public void onEnvelope(
                        P2PPeerTransport.PeerInfo peer,
                        Envelope envelope,
                        byte[] rawPayload,
                        E2eeSession.IncomingResult result) {
                    TestRunner.assertEquals(
                            PaddingHelper.FIXED_ENVELOPE_BYTES,
                            rawPayload.length,
                            "P2P padded frame must be 8192 bytes");
                    if (result instanceof E2eeSession.DummyDropped) {
                        p2pDummyDrops.incrementAndGet();
                    } else if (result instanceof E2eeSession.TextMessage txt) {
                        gotText.complete(txt);
                    }
                }
            });

            p2pA.start();
            int bPort = p2pB.start();
            P2PPeerTransport.PeerInfo peerView =
                    p2pA.connectToPeer("127.0.0.1", bPort).get(5, TimeUnit.SECONDS);

            p2pA.sendEnvelopeToPeer("bob", alice.encryptDummy(peerView.p2pRoomId(), List.of("alice", "bob")));
            for (Envelope env : alice.encryptTextFrames(
                    peerView.p2pRoomId(), "P2P padded!", List.of("alice", "bob"), 0L)) {
                p2pA.sendEnvelopeToPeer("bob", env);
            }

            E2eeSession.TextMessage received = gotText.get(5, TimeUnit.SECONDS);
            TestRunner.assertEquals("P2P padded!", received.text(), "P2P padded text matches");
            TestRunner.assertEquals(1, p2pDummyDrops.get(), "P2P dummy frame dropped cleanly");
        }
    }
}
