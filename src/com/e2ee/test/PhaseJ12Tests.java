package com.e2ee.test;

import com.e2ee.client.AuthClient;
import com.e2ee.client.ChatClient;
import com.e2ee.client.E2eeSession;
import com.e2ee.client.FileTransferManager;
import com.e2ee.client.MailboxSyncClient;
import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.AuthCrypto;
import com.e2ee.client.store.ContactStore;
import com.e2ee.common.Control;
import com.e2ee.common.Envelope;
import com.e2ee.common.FileTransferProtocol;
import com.e2ee.common.FrameIO;
import com.e2ee.common.PaddingHelper;
import com.e2ee.crypto.GroupVault;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.ShamirSecretSharing;
import com.e2ee.crypto.Signing;
import com.e2ee.server.ChatServer;
import com.e2ee.server.OfflineMailboxStore;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/**
 * Phase J12 tests: Offline mailbox (bounded server queue for offline DMs: text, file-chunk,
 * key-share only; 200 envelopes / 2 MiB per recipient; 100 per sender-recipient pair; 7-day
 * expiry; delivery only after READY; deletion only after ACK; client saves before ACKing and
 * deduplicates by signature; compatibility with traffic padding).
 */
public final class PhaseJ12Tests {

    private PhaseJ12Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J12: mailbox store limits (200/recipient, 2 MiB, 100/pair) and 7-day expiry",
                PhaseJ12Tests::testStoreLimitsAndExpiry);
        runner.run("J12: offline DM queues text, file-chunk, key-share only (drops dummy/collab/group)",
                PhaseJ12Tests::testSocketQueueFilteringAndOnlineBypass);
        runner.run("J12: delivery only after READY, save-before-ACK, and signature deduplication",
                PhaseJ12Tests::testReadyAckSaveBeforeAckAndDedup);
        runner.run("J12: offline mailbox with 8192-byte traffic padding, splitting, and server restart",
                PhaseJ12Tests::testPaddedFragmentsAndServerRestart);
    }

    private static void testStoreLimitsAndExpiry() throws Exception {
        Path dir = Files.createTempDirectory("e2ee-j12-store-");
        try {
            AtomicLong now = new AtomicLong(1_700_000_000_000L);
            OfflineMailboxStore store = new OfflineMailboxStore(
                    dir, now::get, OfflineMailboxStore.DEFAULT_EXPIRY_MS);
            String dmAliceBob = Envelope.getDmRoomId("alice", "bob");
            String dmCharlieBob = Envelope.getDmRoomId("charlie", "bob");
            String dmDaveBob = Envelope.getDmRoomId("dave", "bob");

            byte[] smallPayload = dummyEnvelopeBytes("text", dmAliceBob, "alice", 200);

            // Unsupported types rejected.
            for (String badType : List.of("hello", "dummy", "whiteboard", "codepad")) {
                OfflineMailboxStore.EnqueueResult badRes =
                        store.enqueue("alice", "bob", dmAliceBob, badType, smallPayload);
                TestRunner.assertEquals(
                        OfflineMailboxStore.EnqueueStatus.UNSUPPORTED_TYPE,
                        badRes.status(),
                        "Type " + badType + " must not be queued");
            }

            // Pair limit: 100 from Alice -> Bob succeed, 101st fails.
            for (int i = 0; i < OfflineMailboxStore.MAX_ENVELOPES_PER_PAIR; i++) {
                OfflineMailboxStore.EnqueueResult res =
                        store.enqueue("alice", "bob", dmAliceBob, "text", smallPayload);
                TestRunner.assertEquals(OfflineMailboxStore.EnqueueStatus.QUEUED, res.status(),
                        "Pair item " + i + " queued");
            }
            OfflineMailboxStore.EnqueueResult pairOver =
                    store.enqueue("alice", "bob", dmAliceBob, "text", smallPayload);
            TestRunner.assertEquals(OfflineMailboxStore.EnqueueStatus.PAIR_COUNT_LIMIT, pairOver.status(),
                    "101st envelope from same sender must hit PAIR_COUNT_LIMIT");

            // Recipient limit: 100 more from Charlie -> Bob reach 200, then Dave -> Bob fails.
            for (int i = 0; i < OfflineMailboxStore.MAX_ENVELOPES_PER_PAIR; i++) {
                OfflineMailboxStore.EnqueueResult res =
                        store.enqueue("charlie", "bob", dmCharlieBob, "key-share", smallPayload);
                TestRunner.assertEquals(OfflineMailboxStore.EnqueueStatus.QUEUED, res.status(),
                        "Charlie item " + i + " queued");
            }
            TestRunner.assertEquals(200L, store.countForRecipient("bob"), "Bob has 200 items");
            OfflineMailboxStore.EnqueueResult recipOver =
                    store.enqueue("dave", "bob", dmDaveBob, "text", smallPayload);
            TestRunner.assertEquals(OfflineMailboxStore.EnqueueStatus.RECIPIENT_COUNT_LIMIT, recipOver.status(),
                    "201st envelope for Bob must hit RECIPIENT_COUNT_LIMIT");

            // ACK one item frees slot; cross-user ACK fails.
            List<OfflineMailboxStore.MailboxItem> bobPending = store.getPendingForRecipient("bob");
            TestRunner.assertEquals(200L, bobPending.size(), "getPendingForRecipient does not delete");
            String firstId = bobPending.get(0).id();
            TestRunner.assertFalse(store.acknowledge("alice", firstId),
                    "Alice cannot ACK Bob's mailbox item");
            TestRunner.assertTrue(store.acknowledge("bob", firstId),
                    "Bob can ACK his mailbox item");
            TestRunner.assertEquals(199L, store.countForRecipient("bob"), "Bob has 199 after ACK");
            TestRunner.assertEquals(OfflineMailboxStore.EnqueueStatus.QUEUED,
                    store.enqueue("dave", "bob", dmDaveBob, "text", smallPayload).status(),
                    "Dave can enqueue after Bob ACKs");

            // 7-day TTL expiry check.
            now.addAndGet(OfflineMailboxStore.DEFAULT_EXPIRY_MS - 1_000L);
            TestRunner.assertEquals(200L, store.countForRecipient("bob"),
                    "Items remain valid right before 7-day expiry");
            now.addAndGet(2_000L);
            TestRunner.assertEquals(0L, store.countForRecipient("bob"),
                    "All items expire after 7 days");
            TestRunner.assertEquals(0L, store.bytesForRecipient("bob"),
                    "Expired items free byte quota");

            // 2 MiB per-recipient byte cap check (e.g. 64 * 32 KiB = 2 MiB across two senders).
            String dmErinFrank = Envelope.getDmRoomId("erin", "frank");
            String dmGraceFrank = Envelope.getDmRoomId("grace", "frank");
            byte[] bigChunk = dummyEnvelopeBytes("file-chunk", dmErinFrank, "erin", 32 * 1024);
            int addedBytes = 0;
            int erinCount = 0;
            while (erinCount < 60 && addedBytes + bigChunk.length <= OfflineMailboxStore.MAX_BYTES_PER_RECIPIENT) {
                OfflineMailboxStore.EnqueueResult r =
                        store.enqueue("erin", "frank", dmErinFrank, "file-chunk", bigChunk);
                TestRunner.assertEquals(OfflineMailboxStore.EnqueueStatus.QUEUED, r.status(),
                        "Chunk within 2 MiB queued");
                addedBytes += bigChunk.length;
                erinCount++;
            }
            byte[] bigChunkGrace = dummyEnvelopeBytes("file-chunk", dmGraceFrank, "grace", 32 * 1024);
            while (addedBytes + bigChunkGrace.length <= OfflineMailboxStore.MAX_BYTES_PER_RECIPIENT) {
                OfflineMailboxStore.EnqueueResult r =
                        store.enqueue("grace", "frank", dmGraceFrank, "file-chunk", bigChunkGrace);
                TestRunner.assertEquals(OfflineMailboxStore.EnqueueStatus.QUEUED, r.status(),
                        "Grace chunk within 2 MiB queued");
                addedBytes += bigChunkGrace.length;
            }
            OfflineMailboxStore.EnqueueResult overBytes =
                    store.enqueue("grace", "frank", dmGraceFrank, "file-chunk", bigChunkGrace);
            TestRunner.assertEquals(OfflineMailboxStore.EnqueueStatus.RECIPIENT_BYTES_LIMIT, overBytes.status(),
                    "Exceeding 2 MiB per recipient must hit RECIPIENT_BYTES_LIMIT");
        } finally {
            deleteRecursively(dir);
        }
    }

    private static void testSocketQueueFilteringAndOnlineBypass() throws Exception {
        Path serverDir = Files.createTempDirectory("e2ee-j12-filter-");
        try (ChatServer server = new ChatServer(0, serverDir)) {
            server.startBackground();
            int port = server.getPort();

            E2eeSession alice = new E2eeSession("alice");
            E2eeSession bob = new E2eeSession("bob");
            registerAccount(port, "alice", "alice-pass-123", alice);
            registerAccount(port, "bob", "bob-pass-12345", bob);

            String dmRoom = Envelope.getDmRoomId("alice", "bob");
            String groupRoom = "team-room";

            // Initial online handshake so Alice and Bob pin each other's keys.
            AuthClient.LoginResult aliceLogin1 = loginAccount(port, "alice", "alice-pass-123");
            AuthClient.LoginResult bobLogin1 = loginAccount(port, "bob", "bob-pass-12345");
            try (ChatClient clientA = new ChatClient("127.0.0.1", port, "alice", aliceLogin1.token());
                 ChatClient clientB = new ChatClient("127.0.0.1", port, "bob", bobLogin1.token())) {
                CountDownLatch helloBoth = new CountDownLatch(2);
                clientA.addListener(new com.e2ee.client.ChatClientListener() {
                    @Override
                    public void onEnvelope(Envelope env, byte[] raw) {
                        if (alice.processIncoming(env) instanceof E2eeSession.PeerPinned) {
                            helloBoth.countDown();
                        }
                    }
                });
                clientB.addListener(new com.e2ee.client.ChatClientListener() {
                    @Override
                    public void onEnvelope(Envelope env, byte[] raw) {
                        if (bob.processIncoming(env) instanceof E2eeSession.PeerPinned) {
                            helloBoth.countDown();
                        }
                    }
                });
                clientA.setAutoReconnect(false);
                clientB.setAutoReconnect(false);
                clientA.joinRoom(dmRoom);
                clientB.joinRoom(dmRoom);
                clientA.connect();
                clientB.connect();
                Thread.sleep(150);
                clientA.sendEnvelope(alice.createHello(dmRoom));
                clientB.sendEnvelope(bob.createHello(dmRoom));
                TestRunner.assertTrue(helloBoth.await(5, TimeUnit.SECONDS), "Hello handshake completed");

                // While Bob is ONLINE in dmRoom, text goes live and is NOT queued in mailbox.
                clientA.sendEnvelope(alice.encryptText(dmRoom, "live hello", List.of("bob")));
                Thread.sleep(150);
                TestRunner.assertEquals(0L, server.getMailboxStore().countForRecipient("bob"),
                        "Live DM delivery must not queue in offline mailbox");
            }

            // Bob is now OFFLINE. Alice reconnects and sends allowed + disallowed envelope types.
            AuthClient.LoginResult aliceLogin2 = loginAccount(port, "alice", "alice-pass-123");
            try (ChatClient clientA = new ChatClient("127.0.0.1", port, "alice", aliceLogin2.token())) {
                BlockingQueue<Control> controls = new LinkedBlockingQueue<>();
                CountDownLatch connected = new CountDownLatch(1);
                clientA.addListener(new com.e2ee.client.ChatClientListener() {
                    @Override
                    public void onConnected() {
                        connected.countDown();
                    }

                    @Override
                    public void onControl(Control control) {
                        controls.add(control);
                    }
                });
                clientA.setAutoReconnect(false);
                clientA.joinRoom(dmRoom);
                clientA.joinRoom(groupRoom);
                clientA.connect();
                TestRunner.assertTrue(connected.await(5, TimeUnit.SECONDS), "Alice reconnected");

                // Disallowed offline types: dummy, hello, whiteboard, codepad, and group room text.
                clientA.sendEnvelope(alice.encryptDummy(dmRoom, List.of("bob")));
                clientA.sendEnvelope(alice.createHello(dmRoom));
                clientA.sendEnvelope(alice.encryptWhiteboard(
                        dmRoom,
                        new com.e2ee.client.WhiteboardCodec.ClearPayload(),
                        List.of("bob")));
                clientA.sendEnvelope(alice.encryptCodePad(
                        dmRoom,
                        new com.e2ee.client.CodePadCodec.CodePadState(1L, "int a;", "Java"),
                        List.of("bob")));
                clientA.sendEnvelope(alice.encryptText(groupRoom, "group msg", List.of("bob")));
                Thread.sleep(150);
                TestRunner.assertEquals(0L, server.getMailboxStore().countForRecipient("bob"),
                        "Disallowed types and group rooms must never enter offline mailbox");

                // Allowed offline types: text, file-chunk, key-share in dmRoom.
                clientA.sendEnvelope(alice.encryptText(dmRoom, "offline text", List.of("bob")));

                byte[] fileBytes = "offline-secret-file".getBytes(StandardCharsets.UTF_8);
                Path tmpFile = Files.createTempFile("e2ee-j12-", ".txt");
                Files.write(tmpFile, fileBytes);
                try {
                    FileTransferManager.PreparedTransfer prep = FileTransferManager.prepareOutgoing(tmpFile);
                    clientA.sendEnvelope(alice.encryptFileChunk(dmRoom, "bob", prep.chunks().get(0)));
                } finally {
                    Files.deleteIfExists(tmpFile);
                }

                GroupVault.CreatedVault vault = GroupVault.createVault("launch codes", 3, 2);
                clientA.sendEnvelope(alice.encryptKeyShare(
                        dmRoom,
                        "bob",
                        new GroupVault.KeySharePayload(
                                vault.vaultId(), 1, 2, 3, vault.shares().get(0))));

                int queuedControls = 0;
                long deadline = System.currentTimeMillis() + 5_000L;
                while (queuedControls < 3 && System.currentTimeMillis() < deadline) {
                    Control c = controls.poll(1, TimeUnit.SECONDS);
                    if (c != null && Control.OP_MAILBOX_QUEUED.equals(c.getOp())) {
                        queuedControls++;
                    }
                }
                TestRunner.assertEquals(3L, queuedControls, "3 MAILBOX_QUEUED controls received");
                TestRunner.assertEquals(3L, server.getMailboxStore().countForRecipient("bob"),
                        "Mailbox holds text, file-chunk, and key-share for offline Bob");
            }
        } finally {
            deleteRecursively(serverDir);
        }
    }

    private static void testReadyAckSaveBeforeAckAndDedup() throws Exception {
        Path serverDir = Files.createTempDirectory("e2ee-j12-sync-");
        Path bobVaultDir = Files.createTempDirectory("e2ee-j12-bobvault-");
        try (ChatServer server = new ChatServer(0, serverDir)) {
            server.startBackground();
            int port = server.getPort();

            E2eeSession alice = new E2eeSession("alice");
            char[] bobPass = "bob-vault-secret-123".toCharArray();
            KeyPair bobRsa = Rsa.generateKeyPair();
            KeyPair bobEc = Signing.generateKeyPair();
            AccountStorage bobStorage = new AccountStorage("bob", bobVaultDir);
            AccountStorage.UnlockedAccount bobUnlocked =
                    bobStorage.initializeNew(bobPass, bobRsa, bobEc);
            E2eeSession bob = new E2eeSession(bobUnlocked);

            registerAccount(port, "alice", "alice-pass-123", alice);
            registerAccount(port, "bob", new String(bobPass), bob);

            String dmRoom = Envelope.getDmRoomId("alice", "bob");
            // Mutual hello pinning.
            alice.processIncoming(bob.createHello(dmRoom));
            bob.processIncoming(alice.createHello(dmRoom));
            bobStorage.savePinnedPeers(bobUnlocked.vaultKey(), bob.getKeybook().snapshotPeers().values());

            // Alice queues 2 offline DM messages while Bob is offline.
            AuthClient.LoginResult aliceLogin = loginAccount(port, "alice", "alice-pass-123");
            try (ChatClient clientA = new ChatClient("127.0.0.1", port, "alice", aliceLogin.token())) {
                CountDownLatch aConn = new CountDownLatch(1);
                clientA.addListener(new com.e2ee.client.ChatClientListener() {
                    @Override
                    public void onConnected() {
                        aConn.countDown();
                    }
                });
                clientA.setAutoReconnect(false);
                clientA.joinRoom(dmRoom);
                clientA.connect();
                TestRunner.assertTrue(aConn.await(5, TimeUnit.SECONDS), "Alice connected");

                clientA.sendEnvelope(alice.encryptText(dmRoom, "msg-one", List.of("bob")));
                clientA.sendEnvelope(alice.encryptText(dmRoom, "msg-two", List.of("bob")));
                Thread.sleep(200);
                TestRunner.assertEquals(2L, server.getMailboxStore().countForRecipient("bob"),
                        "2 envelopes queued for Bob");
            }

            // 1. Bob connects WITHOUT sending READY: server must NOT deliver yet.
            AuthClient.LoginResult bobLogin1 = loginAccount(port, "bob", new String(bobPass));
            try (ChatClient clientB = new ChatClient("127.0.0.1", port, "bob", bobLogin1.token())) {
                AtomicBoolean failSave = new AtomicBoolean(true);
                List<String> appliedTexts = new ArrayList<>();
                CountDownLatch sync1Done = new CountDownLatch(1);
                CountDownLatch sync2Done = new CountDownLatch(1);
                AtomicInteger syncPhase = new AtomicInteger(1);

                MailboxSyncClient syncClient = new MailboxSyncClient(
                        clientB,
                        bob,
                        (meta, env, res) -> {
                            if (failSave.get()) {
                                // Simulate local disk save failure before ACK.
                                return false;
                            }
                            if (res instanceof E2eeSession.TextMessage txt) {
                                bobStorage.appendRoomMessage(
                                        bobUnlocked.vaultKey(),
                                        txt.roomId(),
                                        new AccountStorage.StoredMessage(
                                                txt.from(), txt.text(), txt.ts(), false, 0L));
                                bobStorage.saveReplayCache(
                                        bobUnlocked.vaultKey(),
                                        bob.getReplayCache().exportSignatures());
                                synchronized (appliedTexts) {
                                    appliedTexts.add(txt.text());
                                }
                            }
                            return true;
                        },
                        new MailboxSyncClient.Listener() {
                            @Override
                            public void onMailboxSyncCompleted(int deliveredCount) {
                                if (syncPhase.get() == 1) {
                                    sync1Done.countDown();
                                } else {
                                    sync2Done.countDown();
                                }
                            }
                        },
                        false);

                clientB.setAutoReconnect(false);
                clientB.addListener(syncClient);
                clientB.joinRoom(dmRoom);
                clientB.connect();
                Thread.sleep(250);
                TestRunner.assertEquals(0L, appliedTexts.size(),
                        "No mailbox delivery before READY control");
                TestRunner.assertEquals(2L, server.getMailboxStore().countForRecipient("bob"),
                        "Server keeps items before READY");

                // 2. Send READY while save fails -> items delivered, NOT ACKed, server still keeps both!
                syncClient.sendReady();
                TestRunner.assertTrue(sync1Done.await(5, TimeUnit.SECONDS), "First sync completed");
                Thread.sleep(150);
                TestRunner.assertEquals(2L, server.getMailboxStore().countForRecipient("bob"),
                        "Server must NOT delete items when client save fails before ACK");

                // 3. Re-send READY with save succeeding -> saves to encrypted vault BEFORE ACKing!
                failSave.set(false);
                syncPhase.set(2);
                CountDownLatch twoAcked = new CountDownLatch(2);
                // Wrap a quick observer or wait for store count to reach 0.
                syncClient.sendReady();
                TestRunner.assertTrue(sync2Done.await(5, TimeUnit.SECONDS), "Second sync completed");

                long deadline = System.currentTimeMillis() + 5_000L;
                while (server.getMailboxStore().countForRecipient("bob") > 0
                        && System.currentTimeMillis() < deadline) {
                    Thread.sleep(25);
                }
                TestRunner.assertEquals(0L, server.getMailboxStore().countForRecipient("bob"),
                        "Server deletes items after client saves and ACKs");
                TestRunner.assertEquals(List.of("msg-one", "msg-two"), appliedTexts,
                        "Messages applied in FIFO order");
                syncClient.close();
            }

            // 4. Simulate crash AFTER save, BEFORE ACK: re-insert one already-saved envelope on server
            //    and verify Bob's restored session dedupes by signature and ACKs it without duplicating history!
            List<OfflineMailboxStore.MailboxItem> emptyCheck =
                    server.getMailboxStore().getPendingForRecipient("bob");
            TestRunner.assertEquals(0L, emptyCheck.size(), "Mailbox empty before simulated un-acked crash");

            AccountStorage.UnlockedAccount bobReloaded = bobStorage.unlock(bobPass);
            List<AccountStorage.StoredMessage> savedHistory = bobReloaded.roomHistories().get(dmRoom);
            TestRunner.assertNotNull(savedHistory, "Bob history persisted before ACK");
            TestRunner.assertEquals(2L, savedHistory.size(), "2 messages saved in Bob vault");

            // Re-enqueue a copy of an already-saved envelope directly into server mailbox.
            // Use a fresh signature from Alice first so we have a real envelope, save it in Bob's
            // replay+history, then simulate server still holding it un-acked.
            Envelope thirdEnv = alice.encryptText(dmRoom, "msg-three", List.of("bob"));
            E2eeSession bobReloadedSession = new E2eeSession(bobReloaded);
            E2eeSession.IncomingResult preSaved = bobReloadedSession.processIncoming(thirdEnv);
            TestRunner.assertTrue(preSaved instanceof E2eeSession.TextMessage, "Pre-saved message valid");
            bobStorage.appendRoomMessage(
                    bobReloaded.vaultKey(),
                    dmRoom,
                    new AccountStorage.StoredMessage("alice", "msg-three", thirdEnv.getTs(), false, 0L));
            bobStorage.saveReplayCache(
                    bobReloaded.vaultKey(),
                    bobReloadedSession.getReplayCache().exportSignatures());

            server.getMailboxStore().enqueue("alice", "bob", dmRoom, "text", thirdEnv.toPayload());
            TestRunner.assertEquals(1L, server.getMailboxStore().countForRecipient("bob"),
                    "Simulated un-acked item sits on server");

            AccountStorage.UnlockedAccount bobRestarted = bobStorage.unlock(bobPass);
            E2eeSession bobRestartedSession = new E2eeSession(bobRestarted);
            AuthClient.LoginResult bobLogin2 = loginAccount(port, "bob", new String(bobPass));
            try (ChatClient clientB = new ChatClient("127.0.0.1", port, "bob", bobLogin2.token())) {
                AtomicInteger dedupCount = new AtomicInteger();
                AtomicInteger newAppliedCount = new AtomicInteger();
                CountDownLatch acked = new CountDownLatch(1);
                MailboxSyncClient syncClient = new MailboxSyncClient(
                        clientB,
                        bobRestartedSession,
                        (meta, env, res) -> {
                            newAppliedCount.incrementAndGet();
                            return true;
                        },
                        new MailboxSyncClient.Listener() {
                            @Override
                            public void onMailboxDuplicateDeduped(
                                    MailboxSyncClient.PendingItemMeta meta, Envelope envelope) {
                                dedupCount.incrementAndGet();
                            }

                            @Override
                            public void onMailboxAcked(String itemId, boolean removed) {
                                if (removed) {
                                    acked.countDown();
                                }
                            }
                        },
                        true);
                clientB.setAutoReconnect(false);
                clientB.addListener(syncClient);
                clientB.joinRoom(dmRoom);
                clientB.connect();

                TestRunner.assertTrue(acked.await(5, TimeUnit.SECONDS),
                        "Deduped item must still be ACKed");
                TestRunner.assertEquals(1L, dedupCount.get(),
                        "Re-delivered item deduped by persisted ECDSA signature");
                TestRunner.assertEquals(0L, newAppliedCount.get(),
                        "Deduped item must not be re-applied to history");
                TestRunner.assertEquals(0L, server.getMailboxStore().countForRecipient("bob"),
                        "Server deleted deduped item after ACK");
                syncClient.close();
            }
        } finally {
            deleteRecursively(serverDir);
            deleteRecursively(bobVaultDir);
        }
    }

    private static void testPaddedFragmentsAndServerRestart() throws Exception {
        Path serverDir = Files.createTempDirectory("e2ee-j12-pad-");
        try {
            E2eeSession alice = new E2eeSession("alice");
            E2eeSession bob = new E2eeSession("bob");
            alice.setTrafficPaddingEnabled(true);
            bob.setTrafficPaddingEnabled(true);

            String dmRoom = Envelope.getDmRoomId("alice", "bob");
            alice.processIncoming(bob.createHello(dmRoom));
            bob.processIncoming(alice.createHello(dmRoom));

            String longText = "OfflinePaddedMessage-".repeat(600); // > 12 KB -> splits into multiple 8192B frames
            List<Envelope> paddedFrames = alice.encryptTextFrames(dmRoom, longText, List.of("bob"), 0L);
            TestRunner.assertTrue(paddedFrames.size() >= 2, "Long offline DM splits across multiple 8192B frames");

            // Phase 1: Alice sends padded frames while Bob is offline; then server restarts.
            try (ChatServer server1 = new ChatServer(0, serverDir)) {
                server1.startBackground();
                int port1 = server1.getPort();
                registerAccount(port1, "alice", "alice-pass-123", alice);
                registerAccount(port1, "bob", "bob-pass-12345", bob);

                AuthClient.LoginResult aliceLogin = loginAccount(port1, "alice", "alice-pass-123");
                try (ChatClient clientA = new ChatClient("127.0.0.1", port1, "alice", aliceLogin.token())) {
                    CountDownLatch aConn = new CountDownLatch(1);
                    clientA.addListener(new com.e2ee.client.ChatClientListener() {
                        @Override
                        public void onConnected() {
                            aConn.countDown();
                        }
                    });
                    clientA.setAutoReconnect(false);
                    clientA.joinRoom(dmRoom);
                    clientA.connect();
                    TestRunner.assertTrue(aConn.await(5, TimeUnit.SECONDS), "Alice connected");

                    for (Envelope env : paddedFrames) {
                        TestRunner.assertEquals(
                                PaddingHelper.FIXED_ENVELOPE_BYTES,
                                env.toPayload().length,
                                "Each queued frame is fixed 8192 bytes");
                        clientA.sendEnvelope(env);
                    }
                    long deadline = System.currentTimeMillis() + 5_000L;
                    while (server1.getMailboxStore().countForRecipient("bob") < paddedFrames.size()
                            && System.currentTimeMillis() < deadline) {
                        Thread.sleep(25);
                    }
                    TestRunner.assertEquals(paddedFrames.size(),
                            server1.getMailboxStore().countForRecipient("bob"),
                            "All padded fragments queued before server restart");
                }
            }

            // Phase 2: New server instance loads persisted mailbox from serverDir; Bob syncs & reassembles.
            try (ChatServer server2 = new ChatServer(0, serverDir)) {
                server2.startBackground();
                int port2 = server2.getPort();
                TestRunner.assertEquals(paddedFrames.size(),
                        server2.getMailboxStore().countForRecipient("bob"),
                        "Queued mailbox frames survive server restart");

                AuthClient.LoginResult bobLogin = loginAccount(port2, "bob", "bob-pass-12345");
                try (ChatClient clientB = new ChatClient("127.0.0.1", port2, "bob", bobLogin.token())) {
                    BlockingQueue<E2eeSession.TextMessage> received = new LinkedBlockingQueue<>();
                    CountDownLatch allAcked = new CountDownLatch(paddedFrames.size());
                    MailboxSyncClient syncClient = new MailboxSyncClient(
                            clientB,
                            bob,
                            (meta, env, res) -> {
                                if (res instanceof E2eeSession.TextMessage txt) {
                                    received.add(txt);
                                }
                                return true;
                            },
                            new MailboxSyncClient.Listener() {
                                @Override
                                public void onMailboxAcked(String itemId, boolean removed) {
                                    if (removed) {
                                        allAcked.countDown();
                                    }
                                }
                            },
                            true);
                    clientB.setAutoReconnect(false);
                    clientB.addListener(syncClient);
                    clientB.joinRoom(dmRoom);
                    clientB.connect();

                    E2eeSession.TextMessage msg = received.poll(5, TimeUnit.SECONDS);
                    TestRunner.assertNotNull(msg, "Bob reassembles padded offline DM after restart");
                    TestRunner.assertEquals(longText, msg.text(), "Reassembled padded plaintext matches");
                    TestRunner.assertTrue(allAcked.await(5, TimeUnit.SECONDS),
                            "All fragment IDs ACKed after reassembled message saved");
                    TestRunner.assertEquals(0L, server2.getMailboxStore().countForRecipient("bob"),
                            "Server mailbox empty after all fragment ACKs");
                    syncClient.close();
                }
            }
        } finally {
            deleteRecursively(serverDir);
        }
    }

    private static byte[] dummyEnvelopeBytes(String type, String roomId, String from, int targetSize) {
        byte[] ct = new byte[Math.max(16, targetSize - 96)];
        Envelope env = new Envelope(
                Envelope.VERSION,
                type,
                roomId,
                from,
                1_700_000_000_000L,
                0L,
                new byte[12],
                ct,
                java.util.Map.of("bob", new byte[256]),
                new byte[64],
                new byte[0]);
        return env.toPayload();
    }

    private static void registerAccount(int port, String username, String password, E2eeSession session)
            throws IOException {
        String secret = AuthCrypto.deriveLoginSecret(password.toCharArray(), username);
        String rsaB64 = Base64.getEncoder().encodeToString(
                Rsa.encodePublicKey(session.getRsaKeyPair().getPublic()));
        String ecB64 = Base64.getEncoder().encodeToString(
                Signing.encodePublicKey(session.getEcdsaKeyPair().getPublic()));
        AuthClient.register("127.0.0.1", port, username, secret, rsaB64, ecB64);
    }

    private static AuthClient.LoginResult loginAccount(int port, String username, String password)
            throws IOException {
        String secret = AuthCrypto.deriveLoginSecret(password.toCharArray(), username);
        return AuthClient.login("127.0.0.1", port, username, secret);
    }

    private static void deleteRecursively(Path dir) throws IOException {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }
}
