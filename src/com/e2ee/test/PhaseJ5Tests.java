package com.e2ee.test;

import com.e2ee.client.AuthClient;
import com.e2ee.client.ChatClient;
import com.e2ee.client.ChatClientListener;
import com.e2ee.client.E2eeSession;
import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.AuthCrypto;
import com.e2ee.client.store.ContactStore;
import com.e2ee.common.Control;
import com.e2ee.common.Envelope;
import com.e2ee.crypto.Fingerprint;
import com.e2ee.crypto.Keybook;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;
import com.e2ee.server.ChatServer;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * Phase J5 tests: contact store limits &amp; encrypted persistence, live LOOKUP_KEYS without session
 * replacement, directory-key mismatch blocking, DM room authorization &amp; E2EE round trip,
 * history restore across logout/login, and per-peer trust/block state shared across rooms.
 */
public final class PhaseJ5Tests {

    private PhaseJ5Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J5: directory mismatch blocks peer without trusting server keys",
                PhaseJ5Tests::testDirectoryMismatchBlocks);
        runner.run("J5: contacts and DM history restore across logout/login and delete on remove",
                PhaseJ5Tests::testHistoryAndContactsRestore);
        runner.run("J5: per-peer pinned keys, verified badge, and block state shared across rooms",
                PhaseJ5Tests::testPeerStateSharedAcrossRooms);
        runner.run("J5: contact store max 100 limit, dm room naming, live lookup, and server DM auth",
                PhaseJ5Tests::testContactLimitsLiveLookupAndDmRoomAuth);
    }

    private static void testDirectoryMismatchBlocks() throws Exception {
        Path serverDir = Files.createTempDirectory("e2ee-j5-dir-");
        try (ChatServer server = new ChatServer(0, serverDir)) {
            server.startBackground();
            int port = server.getPort();

            KeyPair aliceRsa = Rsa.generateKeyPair();
            KeyPair aliceEc = Signing.generateKeyPair();
            KeyPair bobDirRsa = Rsa.generateKeyPair();
            KeyPair bobDirEc = Signing.generateKeyPair();

            String aliceSecret = AuthCrypto.deriveLoginSecret("alice-pass-123".toCharArray(), "alice");
            String bobSecret = AuthCrypto.deriveLoginSecret("bob-pass-12345".toCharArray(), "bob");

            AuthClient.RegisterResult regAlice = AuthClient.register(
                    "127.0.0.1",
                    port,
                    "alice",
                    aliceSecret,
                    Base64.getEncoder().encodeToString(Rsa.encodePublicKey(aliceRsa.getPublic())),
                    Base64.getEncoder().encodeToString(Signing.encodePublicKey(aliceEc.getPublic())));
            AuthClient.register(
                    "127.0.0.1",
                    port,
                    "bob",
                    bobSecret,
                    Base64.getEncoder().encodeToString(Rsa.encodePublicKey(bobDirRsa.getPublic())),
                    Base64.getEncoder().encodeToString(Signing.encodePublicKey(bobDirEc.getPublic())));

            E2eeSession alice = new E2eeSession("alice", "alice", aliceRsa, aliceEc);
            AuthClient.DirectoryKeys bobKeys = AuthClient.lookupKeys(
                    "127.0.0.1", port, regAlice.token(), "bob");
            alice.setContactDirectoryKeys(
                    bobKeys.username(), bobKeys.rsaPublicKeyB64(), bobKeys.ecdsaPublicKeyB64());

            // Directory keys from server MUST NOT pin or verify the peer automatically.
            TestRunner.assertFalse(alice.getKeybook().contains("bob"),
                    "Directory lookup must not pin Bob before hello");
            TestRunner.assertFalse(alice.isPeerVerified("bob"),
                    "Directory lookup must not mark Bob verified");

            // Bob sends a signed hello using DIFFERENT keys than what the server directory reported.
            E2eeSession bobRogue = new E2eeSession("bob");
            String dmRoom = ContactStore.getDmRoomId("alice", "bob");
            E2eeSession.IncomingResult res = alice.processIncoming(bobRogue.createHello(dmRoom));

            TestRunner.assertTrue(res instanceof E2eeSession.KeyChanged,
                    "Mismatched hello vs directory keys must trigger KeyChanged");
            E2eeSession.KeyChanged kc = (E2eeSession.KeyChanged) res;
            TestRunner.assertEquals(Keybook.KeyChangeReason.DIRECTORY_MISMATCH, kc.event().reason(),
                    "Reason must be DIRECTORY_MISMATCH");
            TestRunner.assertTrue(alice.isPeerBlocked("bob"),
                    "Peer must be blocked on directory mismatch");
            TestRunner.assertFalse(alice.getKeybook().contains("bob"),
                    "Mismatched hello keys must NOT be pinned");

            Fingerprint expectedFp = alice.getPeerFingerprint("bob");
            Fingerprint newFp = alice.getPendingNewFingerprint("bob");
            TestRunner.assertNotNull(expectedFp, "Expected directory fingerprint available for inspection");
            TestRunner.assertNotNull(newFp, "Received hello fingerprint available for inspection");
            TestRunner.assertFalse(expectedFp.hex().equals(newFp.hex()),
                    "Expected directory fingerprint and mismatched hello fingerprint must differ");

            // Outgoing encryption excludes blocked Bob; incoming messages from Bob are dropped.
            Envelope out = alice.encryptText(dmRoom, "should not reach bob", Set.of("bob"));
            TestRunner.assertFalse(out.getWrappedKeys().containsKey("bob"),
                    "Blocked contact must have no wrapped key");

            bobRogue.processIncoming(alice.createHello(dmRoom));
            Envelope fromRogue = bobRogue.encryptText(dmRoom, "hello from rogue", Set.of("alice"));
            E2eeSession.IncomingResult dropped = alice.processIncoming(fromRogue);
            TestRunner.assertTrue(
                    dropped instanceof E2eeSession.Dropped d && "peer-blocked".equals(d.reason()),
                    "Incoming envelope from blocked peer must be dropped");

            // Choosing Keep old key pins the directory keys and unblocks Bob.
            TestRunner.assertTrue(alice.keepOldKey("bob"), "keepOldKey succeeds on directory mismatch");
            TestRunner.assertFalse(alice.isPeerBlocked("bob"), "Bob unblocked after keeping directory key");
            TestRunner.assertTrue(alice.getKeybook().contains("bob"), "Directory key pinned after keepOldKey");
            E2eeSession bobReal = new E2eeSession("bob", "bob", bobDirRsa, bobDirEc);
            bobReal.processIncoming(alice.createHello(dmRoom));
            Envelope fromRealBob = bobReal.encryptText(dmRoom, "real bob", Set.of("alice"));
            E2eeSession.IncomingResult realMsg = alice.processIncoming(fromRealBob);
            TestRunner.assertTrue(
                    realMsg instanceof E2eeSession.TextMessage t && "real bob".equals(t.text()),
                    "Real Bob matching directory keys can message after keepOldKey");
        } finally {
            deleteRecursively(serverDir);
        }
    }

    private static void testHistoryAndContactsRestore() throws Exception {
        Path clientDir = Files.createTempDirectory("e2ee-j5-hist-");
        try {
            char[] password = "alice-vault-password".toCharArray();
            KeyPair aliceRsa = Rsa.generateKeyPair();
            KeyPair aliceEc = Signing.generateKeyPair();
            KeyPair bobRsa = Rsa.generateKeyPair();
            KeyPair bobEc = Signing.generateKeyPair();
            String bobRsaB64 = Base64.getEncoder().encodeToString(Rsa.encodePublicKey(bobRsa.getPublic()));
            String bobEcB64 = Base64.getEncoder().encodeToString(Signing.encodePublicKey(bobEc.getPublic()));

            AccountStorage storage = new AccountStorage("alice", clientDir);
            AccountStorage.UnlockedAccount init = storage.initializeNew(password, aliceRsa, aliceEc);

            ContactStore contacts = new ContactStore("alice", init.contacts());
            contacts.addContact("Bob", bobRsaB64, bobEcB64, 10_000L);
            storage.saveContacts(init.vaultKey(), contacts.listContacts());

            String dmRoom = ContactStore.getDmRoomId("alice", "bob");
            TestRunner.assertEquals("dm:alice:bob", dmRoom, "Sorted canonical DM roomId");
            storage.saveRoomHistory(init.vaultKey(), dmRoom, List.of(
                    new AccountStorage.StoredMessage("alice", "hey bob", 1001L, true, 0L),
                    new AccountStorage.StoredMessage("bob", "hey alice", 1002L, false, 0L)));

            // Re-open vault after simulated logout/login.
            AccountStorage reloadedStorage = new AccountStorage("alice", clientDir);
            AccountStorage.UnlockedAccount unlocked = reloadedStorage.unlock(password);

            TestRunner.assertEquals(1L, unlocked.contacts().size(), "Contact restored");
            TestRunner.assertEquals("bob", unlocked.contacts().get(0).username(), "Canonical contact username");
            TestRunner.assertEquals(bobRsaB64, unlocked.contacts().get(0).rsaPublicKeyB64(), "Directory RSA restored");

            List<AccountStorage.StoredMessage> restoredDm = unlocked.roomHistories().get(dmRoom);
            TestRunner.assertNotNull(restoredDm, "DM history restored");
            TestRunner.assertEquals(2L, restoredDm.size(), "Two DM messages restored");
            TestRunner.assertEquals("hey bob", restoredDm.get(0).text(), "First DM message");
            TestRunner.assertEquals("hey alice", restoredDm.get(1).text(), "Second DM message");

            // Restored E2eeSession loads directory keys from unlocked contacts -> mismatch still blocks!
            E2eeSession restoredSession = new E2eeSession(unlocked);
            E2eeSession fakeBob = new E2eeSession("bob");
            E2eeSession.IncomingResult mismatch = restoredSession.processIncoming(fakeBob.createHello(dmRoom));
            TestRunner.assertTrue(mismatch instanceof E2eeSession.KeyChanged,
                    "Restored contact directory keys detect mismatch after relogin");

            // Removing contact deletes contact + DM history file.
            contacts.removeContact("bob");
            reloadedStorage.saveContacts(unlocked.vaultKey(), contacts.listContacts());
            reloadedStorage.deleteRoomHistory(dmRoom);
            AccountStorage.UnlockedAccount afterRemove = reloadedStorage.unlock(password);
            TestRunner.assertEquals(0L, afterRemove.contacts().size(), "Contact removed");
            TestRunner.assertTrue(afterRemove.roomHistories().get(dmRoom) == null,
                    "DM history deleted when contact removed");
        } finally {
            deleteRecursively(clientDir);
        }
    }

    private static void testPeerStateSharedAcrossRooms() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob1 = new E2eeSession("bob");
        E2eeSession bob2 = new E2eeSession("bob");

        String dmRoom = ContactStore.getDmRoomId("alice", "bob");
        String groupRoom = "project-alpha";

        // Handshake and verify Bob inside the DM room.
        alice.processIncoming(bob1.createHello(dmRoom));
        bob1.processIncoming(alice.createHello(dmRoom));
        TestRunner.assertTrue(alice.markPeerVerified("bob"), "Mark Bob verified in DM");

        // In groupRoom, Bob is ALREADY pinned & verified (per-peer, not per-room).
        TestRunner.assertTrue(alice.isPeerVerified("bob"), "Verified state shared across rooms");
        Envelope groupMsg = alice.encryptText(groupRoom, "hello team", Set.of("bob"));
        TestRunner.assertTrue(groupMsg.getWrappedKeys().containsKey("bob"),
                "Alice can encrypt to Bob in group room using DM-pinned key");
        E2eeSession.IncomingResult bobGroupGot = bob1.processIncoming(groupMsg);
        TestRunner.assertTrue(
                bobGroupGot instanceof E2eeSession.TextMessage t && "hello team".equals(t.text()),
                "Bob decrypts group message");

        // Key change observed in groupRoom blocks Bob in dmRoom too!
        E2eeSession.IncomingResult kc = alice.processIncoming(bob2.createHello(groupRoom));
        TestRunner.assertTrue(kc instanceof E2eeSession.KeyChanged, "Key change detected in group room");
        TestRunner.assertTrue(alice.isPeerBlocked("bob"), "Bob blocked account-wide");
        TestRunner.assertFalse(alice.isPeerVerified("bob"), "Blocked peer not verified");

        Envelope dmAttempt = alice.encryptText(dmRoom, "blocked check", Set.of("bob"));
        TestRunner.assertFalse(dmAttempt.getWrappedKeys().containsKey("bob"),
                "Blocked peer excluded from DM encryption after group room key change");

        Envelope bobOldDm = bob1.encryptText(dmRoom, "old key dm", Set.of("alice"));
        E2eeSession.IncomingResult droppedDm = alice.processIncoming(bobOldDm);
        TestRunner.assertTrue(
                droppedDm instanceof E2eeSession.Dropped d && "peer-blocked".equals(d.reason()),
                "DM message from Bob dropped while blocked via group room");

        // Accept new key -> unblocks across all rooms, verified badge reset.
        TestRunner.assertTrue(alice.acceptKeyChange("bob"), "Accept new key");
        TestRunner.assertFalse(alice.isPeerBlocked("bob"), "Unblocked across all rooms");
        TestRunner.assertFalse(alice.isPeerVerified("bob"), "Verified status reset after key change");

        bob2.processIncoming(alice.createHello(dmRoom));
        Envelope dmToBob2 = alice.encryptText(dmRoom, "dm after accept", Set.of("bob"));
        E2eeSession.IncomingResult bob2DmGot = bob2.processIncoming(dmToBob2);
        TestRunner.assertTrue(
                bob2DmGot instanceof E2eeSession.TextMessage t && "dm after accept".equals(t.text()),
                "DM messaging restored with Bob2");
    }

    private static void testContactLimitsLiveLookupAndDmRoomAuth() throws Exception {
        // 1. ContactStore limits: max 100, no self, no duplicates.
        KeyPair sampleRsa = Rsa.generateKeyPair();
        KeyPair sampleEc = Signing.generateKeyPair();
        String rsaB64 = Base64.getEncoder().encodeToString(Rsa.encodePublicKey(sampleRsa.getPublic()));
        String ecB64 = Base64.getEncoder().encodeToString(Signing.encodePublicKey(sampleEc.getPublic()));

        ContactStore store = new ContactStore("alice");
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> store.addContact("ALICE", rsaB64, ecB64, 1L),
                "Cannot add self as contact");

        for (int i = 0; i < ContactStore.MAX_CONTACTS; i++) {
            store.addContact("user_" + i, rsaB64, ecB64, i);
        }
        TestRunner.assertEquals(100L, store.size(), "Max 100 contacts stored");
        TestRunner.assertThrows(IllegalStateException.class,
                () -> store.addContact("user_100", rsaB64, ecB64, 100L),
                "101st contact rejected");
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> store.addContact("USER_0", rsaB64, ecB64, 100L),
                "Duplicate case-insensitive contact rejected");

        // 2. Live server: ChatClient.lookupKeys does not replace session; DM auth enforced; E2EE DM works.
        Path serverDir = Files.createTempDirectory("e2ee-j5-live-");
        try (ChatServer server = new ChatServer(0, serverDir)) {
            server.startBackground();
            int port = server.getPort();

            KeyPair aliceRsa = Rsa.generateKeyPair();
            KeyPair aliceEc = Signing.generateKeyPair();
            KeyPair bobRsa = Rsa.generateKeyPair();
            KeyPair bobEc = Signing.generateKeyPair();
            KeyPair eveRsa = Rsa.generateKeyPair();
            KeyPair eveEc = Signing.generateKeyPair();

            AuthClient.RegisterResult regAlice = AuthClient.register(
                    "127.0.0.1", port, "alice",
                    AuthCrypto.deriveLoginSecret("alice-pw-123".toCharArray(), "alice"),
                    Base64.getEncoder().encodeToString(Rsa.encodePublicKey(aliceRsa.getPublic())),
                    Base64.getEncoder().encodeToString(Signing.encodePublicKey(aliceEc.getPublic())));
            AuthClient.RegisterResult regBob = AuthClient.register(
                    "127.0.0.1", port, "bob",
                    AuthCrypto.deriveLoginSecret("bob-pw-12345".toCharArray(), "bob"),
                    Base64.getEncoder().encodeToString(Rsa.encodePublicKey(bobRsa.getPublic())),
                    Base64.getEncoder().encodeToString(Signing.encodePublicKey(bobEc.getPublic())));
            AuthClient.RegisterResult regEve = AuthClient.register(
                    "127.0.0.1", port, "eve",
                    AuthCrypto.deriveLoginSecret("eve-pw-12345".toCharArray(), "eve"),
                    Base64.getEncoder().encodeToString(Rsa.encodePublicKey(eveRsa.getPublic())),
                    Base64.getEncoder().encodeToString(Signing.encodePublicKey(eveEc.getPublic())));

            String dmRoom = ContactStore.getDmRoomId("bob", "alice");
            TestRunner.assertEquals("dm:alice:bob", dmRoom, "DM room ID sorted");

            BlockingQueue<Control> aliceControls = new LinkedBlockingQueue<>();
            BlockingQueue<Control> bobControls = new LinkedBlockingQueue<>();
            BlockingQueue<Control> eveControls = new LinkedBlockingQueue<>();
            BlockingQueue<Envelope> bobEnvelopes = new LinkedBlockingQueue<>();

            try (ChatClient aliceClient = new ChatClient("127.0.0.1", port, "alice", regAlice.token());
                 ChatClient bobClient = new ChatClient("127.0.0.1", port, "bob", regBob.token());
                 ChatClient eveClient = new ChatClient("127.0.0.1", port, "eve", regEve.token())) {
                aliceClient.setAutoReconnect(false);
                bobClient.setAutoReconnect(false);
                eveClient.setAutoReconnect(false);

                aliceClient.addListener(new ChatClientListener() {
                    @Override
                    public void onControl(Control control) {
                        aliceControls.offer(control);
                    }
                });
                bobClient.addListener(new ChatClientListener() {
                    @Override
                    public void onControl(Control control) {
                        bobControls.offer(control);
                    }

                    @Override
                    public void onEnvelope(Envelope envelope, byte[] rawPayload) {
                        bobEnvelopes.offer(envelope);
                    }
                });
                eveClient.addListener(new ChatClientListener() {
                    @Override
                    public void onControl(Control control) {
                        eveControls.offer(control);
                    }
                });

                aliceClient.joinRoom("general");
                aliceClient.connect();
                awaitPresence(aliceControls, "general", Set.of("alice"));

                // Live lookupKeys over active ChatClient MUST succeed AND keep Alice connected!
                AuthClient.DirectoryKeys bobDir = aliceClient.lookupKeys("bob");
                TestRunner.assertEquals("bob", bobDir.username(), "Live lookupKeys returned bob");
                TestRunner.assertTrue(aliceClient.isConnected(),
                        "Active ChatClient stays connected after lookupKeys");

                // Eve cannot join dm:alice:bob in authenticated mode.
                eveClient.connect();
                eveClient.joinRoom(dmRoom);
                Control eveErr = awaitError(eveControls, 3000);
                TestRunner.assertEquals("invalid-room", eveErr.get("reason"),
                        "Non-participant Eve cannot join dm:alice:bob");

                // Alice & Bob auto-join dm:alice:bob and exchange E2EE hello + text.
                E2eeSession aliceSession = new E2eeSession("alice", "alice", aliceRsa, aliceEc);
                E2eeSession bobSession = new E2eeSession("bob", "bob", bobRsa, bobEc);
                aliceSession.setContactDirectoryKeys(
                        bobDir.username(), bobDir.rsaPublicKeyB64(), bobDir.ecdsaPublicKeyB64());

                aliceClient.joinRoom(dmRoom);
                bobClient.joinRoom(dmRoom);
                bobClient.connect();
                awaitPresence(aliceControls, dmRoom, Set.of("alice", "bob"));
                awaitPresence(bobControls, dmRoom, Set.of("alice", "bob"));

                aliceClient.sendEnvelope(aliceSession.createHello(dmRoom));
                Envelope helloForBob = bobEnvelopes.poll(3000, TimeUnit.MILLISECONDS);
                TestRunner.assertNotNull(helloForBob, "Bob receives Alice hello in DM");
                TestRunner.assertTrue(
                        bobSession.processIncoming(helloForBob) instanceof E2eeSession.PeerPinned,
                        "Bob pins Alice from DM hello");

                Envelope aliceDm = aliceSession.encryptText(
                        dmRoom,
                        "direct secret",
                        Set.of()); // Bob not pinned on Alice yet -> pin Bob first
                TestRunner.assertTrue(aliceDm.getWrappedKeys().isEmpty(), "No keys yet");

                aliceSession.processIncoming(bobSession.createHello(dmRoom));
                Envelope realDm = aliceSession.encryptText(dmRoom, "direct secret", Set.of("bob"));
                aliceClient.sendEnvelope(realDm);

                Envelope bobGot = bobEnvelopes.poll(3000, TimeUnit.MILLISECONDS);
                TestRunner.assertNotNull(bobGot, "Bob receives DM text");
                E2eeSession.IncomingResult opened = bobSession.processIncoming(bobGot);
                TestRunner.assertTrue(
                        opened instanceof E2eeSession.TextMessage t && "direct secret".equals(t.text()),
                        "Bob decrypts direct secret");
            }
        } finally {
            deleteRecursively(serverDir);
        }
    }

    private static void awaitPresence(
            BlockingQueue<Control> queue, String roomId, Set<String> expectedUsers)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + 4000L;
        while (System.currentTimeMillis() < deadline) {
            Control c = queue.poll(deadline - System.currentTimeMillis(), TimeUnit.MILLISECONDS);
            if (c != null
                    && Control.OP_PRESENCE.equals(c.getOp())
                    && roomId.equals(c.get("roomId"))
                    && c.getPresenceUsers().containsAll(expectedUsers)) {
                return;
            }
        }
        throw new AssertionError("Timed out waiting for presence " + expectedUsers + " in " + roomId);
    }

    private static Control awaitError(BlockingQueue<Control> queue, long timeoutMs)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            Control c = queue.poll(deadline - System.currentTimeMillis(), TimeUnit.MILLISECONDS);
            if (c != null && Control.OP_ERROR.equals(c.getOp())) {
                return c;
            }
        }
        throw new AssertionError("Timed out waiting for ERROR control frame");
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }
}
