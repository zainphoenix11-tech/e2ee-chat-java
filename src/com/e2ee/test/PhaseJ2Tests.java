package com.e2ee.test;

import com.e2ee.client.ChatClient;
import com.e2ee.client.ChatClientListener;
import com.e2ee.client.E2eeSession;
import com.e2ee.common.Control;
import com.e2ee.common.Envelope;
import com.e2ee.crypto.Aes;
import com.e2ee.crypto.EnvelopeCrypto;
import com.e2ee.crypto.Keybook;
import com.e2ee.crypto.ReplayCache;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;
import com.e2ee.server.ChatServer;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Phase J2 tests: RSA-OAEP, AES-256-GCM, ECDSA P-256, 1:1 and 3-person E2EE socket round trips,
 * missing wrapped-key rejection, tampered ct/iv/wrappedKeys, forged sender, replay drops, and
 * key-change recording without overwriting pinned keys.
 */
public final class PhaseJ2Tests {

    private PhaseJ2Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J2: RSA-OAEP, AES-256-GCM, and ECDSA P-256 primitives",
                PhaseJ2Tests::testCryptoPrimitives);
        runner.run("J2: 1:1 E2EE round trip over real sockets with hello handshake",
                PhaseJ2Tests::testOneToOneSocketRoundTrip);
        runner.run("J2: 3-person group E2EE round trip over real sockets",
                PhaseJ2Tests::testThreePersonSocketRoundTrip);
        runner.run("J2: third user without a wrapped key cannot decrypt",
                PhaseJ2Tests::testMissingWrappedKeyCannotDecrypt);
        runner.run("J2: tampered ct, iv, and wrappedKeys rejected (sig verified first)",
                PhaseJ2Tests::testTamperedFieldsRejected);
        runner.run("J2: forged 'from' and unknown sender dropped",
                PhaseJ2Tests::testForgedFromDropped);
        runner.run("J2: replayed envelope dropped and ReplayCache bounded at 2000",
                PhaseJ2Tests::testReplayDroppedAndBounded);
        runner.run("J2: key-change recorded and pinned keys never replaced",
                PhaseJ2Tests::testKeyChangeRecordedAndPinnedKept);
    }

    private static void testCryptoPrimitives() throws Exception {
        KeyPair rsaA = Rsa.generateKeyPair();
        KeyPair rsaB = Rsa.generateKeyPair();
        SecretKey aesKey = Aes.generateKey();
        byte[] wrapped = Rsa.wrapKey(aesKey, rsaA.getPublic());
        SecretKey unwrapped = Rsa.unwrapKey(wrapped, rsaA.getPrivate());

        byte[] plaintext = "primitive test payload".getBytes(StandardCharsets.UTF_8);
        Aes.EncryptedData enc = Aes.encrypt(plaintext, aesKey);
        TestRunner.assertEquals(12L, enc.iv().length, "AES-GCM IV must be 12 bytes");
        byte[] dec = Aes.decrypt(enc.ciphertext(), unwrapped, enc.iv());
        TestRunner.assertArrayEquals(plaintext, dec, "AES-GCM decrypt with unwrapped key");

        TestRunner.assertThrows(GeneralSecurityException.class,
                () -> Rsa.unwrapKey(wrapped, rsaB.getPrivate()),
                "Wrong RSA private key must fail unwrap");

        byte[] badCt = enc.ciphertext();
        badCt[0] ^= 0x01;
        TestRunner.assertThrows(GeneralSecurityException.class,
                () -> Aes.decrypt(badCt, unwrapped, enc.iv()),
                "Tampered AES-GCM ciphertext must fail authentication tag");

        KeyPair ec = Signing.generateKeyPair();
        byte[] sig = Signing.sign(plaintext, ec.getPrivate());
        TestRunner.assertTrue(Signing.verify(plaintext, sig, ec.getPublic()), "Valid ECDSA sig");
        byte[] badMsg = plaintext.clone();
        badMsg[0] ^= 0x01;
        TestRunner.assertFalse(Signing.verify(badMsg, sig, ec.getPublic()), "Tampered message fails ECDSA");
    }

    private static void testOneToOneSocketRoundTrip() throws Exception {
        try (ChatServer server = new ChatServer(0)) {
            server.startBackground();
            int port = server.getPort();

            try (TestPeer alice = new TestPeer(port, "alice");
                 TestPeer bob = new TestPeer(port, "bob")) {
                alice.joinAndConnect("room1");
                bob.joinAndConnect("room1");

                alice.awaitPinned("bob", 5000);
                bob.awaitPinned("alice", 5000);

                String secret = "Hello Bob, end-to-end secret!";
                Envelope sent = alice.sendEncrypted("room1", secret, List.of("alice", "bob"));
                TestRunner.assertFalse(
                        Arrays.equals(secret.getBytes(StandardCharsets.UTF_8), sent.getCt()),
                        "Wire ciphertext must not equal plaintext");
                TestRunner.assertEquals(12L, sent.getIv().length, "Wire IV must be 12 bytes");
                TestRunner.assertTrue(sent.getWrappedKeys().containsKey("bob"), "Wrapped key for bob");
                TestRunner.assertFalse(sent.getWrappedKeys().containsKey("alice"), "Sender excluded");

                E2eeSession.TextMessage receivedByBob = bob.awaitTextMessage(5000);
                TestRunner.assertEquals("alice", receivedByBob.from(), "Sender id");
                TestRunner.assertEquals(secret, receivedByBob.text(), "Decrypted plaintext");

                String reply = "Got it Alice, replying securely.";
                bob.sendEncrypted("room1", reply, List.of("alice", "bob"));
                E2eeSession.TextMessage receivedByAlice = alice.awaitTextMessage(5000);
                TestRunner.assertEquals("bob", receivedByAlice.from(), "Reply sender id");
                TestRunner.assertEquals(reply, receivedByAlice.text(), "Reply plaintext");

                // Ensure hello handshake did not loop: each side sent at most 2 hellos (initial + 1 reply).
                TestRunner.assertTrue(alice.hellosSent.get() <= 2,
                        "Alice should not hello-loop: " + alice.hellosSent.get());
                TestRunner.assertTrue(bob.hellosSent.get() <= 2,
                        "Bob should not hello-loop: " + bob.hellosSent.get());
            }
        }
    }

    private static void testThreePersonSocketRoundTrip() throws Exception {
        try (ChatServer server = new ChatServer(0)) {
            server.startBackground();
            int port = server.getPort();

            try (TestPeer alice = new TestPeer(port, "alice");
                 TestPeer bob = new TestPeer(port, "bob");
                 TestPeer carol = new TestPeer(port, "carol")) {
                alice.joinAndConnect("group1");
                bob.joinAndConnect("group1");
                carol.joinAndConnect("group1");

                alice.awaitPinned("bob", 5000);
                alice.awaitPinned("carol", 5000);
                bob.awaitPinned("alice", 5000);
                carol.awaitPinned("alice", 5000);

                String groupSecret = "Three-party encrypted broadcast";
                Envelope sent = alice.sendEncrypted("group1", groupSecret, List.of("alice", "bob", "carol"));
                TestRunner.assertEquals(2L, sent.getWrappedKeys().size(), "Two recipients wrapped");

                E2eeSession.TextMessage bobMsg = bob.awaitTextMessage(5000);
                E2eeSession.TextMessage carolMsg = carol.awaitTextMessage(5000);
                TestRunner.assertEquals(groupSecret, bobMsg.text(), "Bob decrypts group message");
                TestRunner.assertEquals(groupSecret, carolMsg.text(), "Carol decrypts group message");
            }
        }
    }

    private static void testMissingWrappedKeyCannotDecrypt() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");
        E2eeSession carol = new E2eeSession("carol");

        // All three exchange hellos so Carol even knows Alice's ECDSA public key.
        carol.processIncoming(alice.createHello("room1"));
        bob.processIncoming(alice.createHello("room1"));
        alice.processIncoming(bob.createHello("room1"));
        alice.processIncoming(carol.createHello("room1"));

        // Alice encrypts ONLY for Bob (omitting Carol).
        Envelope bobOnly = alice.encryptText("room1", "for bob only", Set.of("bob"));

        TestRunner.assertThrows(GeneralSecurityException.class,
                () -> EnvelopeCrypto.openText(
                        bobOnly, "carol", carol.getRsaKeyPair().getPrivate(), alice.getEcdsaKeyPair().getPublic()),
                "Carol without wrapped key must fail EnvelopeCrypto.open");

        E2eeSession.IncomingResult carolResult = carol.processIncoming(bobOnly);
        TestRunner.assertTrue(carolResult instanceof E2eeSession.Dropped d && "decrypt-failed".equals(d.reason()),
                "Carol session must drop envelope with no wrapped key");

        E2eeSession.IncomingResult bobResult = bob.processIncoming(bobOnly);
        TestRunner.assertTrue(bobResult instanceof E2eeSession.TextMessage t && "for bob only".equals(t.text()),
                "Bob must decrypt his wrapped message");
    }

    private static void testTamperedFieldsRejected() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");

        bob.processIncoming(alice.createHello("room1"));
        alice.processIncoming(bob.createHello("room1"));

        Envelope valid = alice.encryptText("room1", "integrity test", Set.of("bob"));

        // 1. Tamper ct.
        byte[] badCt = valid.getCt();
        badCt[0] ^= 0x40;
        Envelope tamperedCt = copyWith(valid, valid.getIv(), badCt, valid.getWrappedKeys());
        assertInvalidSignature(bob, tamperedCt, alice.getEcdsaKeyPair().getPublic(), "Tampered ct");

        // 2. Tamper iv.
        byte[] badIv = valid.getIv();
        badIv[0] ^= 0x20;
        Envelope tamperedIv = copyWith(valid, badIv, valid.getCt(), valid.getWrappedKeys());
        assertInvalidSignature(bob, tamperedIv, alice.getEcdsaKeyPair().getPublic(), "Tampered iv");

        // 3. Tamper wrappedKeys (flip byte in bob's wrapped key).
        Map<String, byte[]> badWrapped = new TreeMap<>(valid.getWrappedKeys());
        byte[] bobKey = badWrapped.get("bob").clone();
        bobKey[0] ^= 0x10;
        badWrapped.put("bob", bobKey);
        Envelope tamperedWrapped = copyWith(valid, valid.getIv(), valid.getCt(), badWrapped);
        assertInvalidSignature(bob, tamperedWrapped, alice.getEcdsaKeyPair().getPublic(), "Tampered wrappedKeys");

        // 4. Tamper wrappedKeys by adding an extra recipient after signing.
        Map<String, byte[]> extraWrapped = new TreeMap<>(valid.getWrappedKeys());
        extraWrapped.put("eve", bobKey);
        Envelope extraRecipient = copyWith(valid, valid.getIv(), valid.getCt(), extraWrapped);
        assertInvalidSignature(bob, extraRecipient, alice.getEcdsaKeyPair().getPublic(), "Extra wrappedKey");
    }

    private static void testForgedFromDropped() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");
        E2eeSession carol = new E2eeSession("carol");

        bob.processIncoming(alice.createHello("room1"));
        bob.processIncoming(carol.createHello("room1"));
        PublicKey bobRsa = bob.getRsaKeyPair().getPublic();

        // Carol forges from="alice", encrypts for Bob, and signs with Carol's own private ECDSA key.
        Envelope forged = EnvelopeCrypto.encryptTextForRecipients(
                "I am definitely Alice",
                "room1",
                "alice",
                System.currentTimeMillis(),
                0L,
                Map.of("bob", bobRsa),
                carol.getEcdsaKeyPair().getPrivate());

        E2eeSession.IncomingResult res = bob.processIncoming(forged);
        TestRunner.assertTrue(res instanceof E2eeSession.Dropped d && "invalid-signature".equals(d.reason()),
                "Forged 'from' signed by Carol must be dropped as invalid-signature");

        // Unknown/unpinned sender 'mallory' must also be dropped.
        E2eeSession mallory = new E2eeSession("mallory");
        Envelope fromUnknown = EnvelopeCrypto.encryptTextForRecipients(
                "hello from stranger",
                "room1",
                "mallory",
                System.currentTimeMillis(),
                0L,
                Map.of("bob", bobRsa),
                mallory.getEcdsaKeyPair().getPrivate());
        E2eeSession.IncomingResult unknownRes = bob.processIncoming(fromUnknown);
        TestRunner.assertTrue(
                unknownRes instanceof E2eeSession.Dropped d && "unknown-sender".equals(d.reason()),
                "Unpinned sender must be dropped");
    }

    private static void testReplayDroppedAndBounded() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");

        Envelope hello = alice.createHello("room1");
        E2eeSession.IncomingResult firstHello = bob.processIncoming(hello);
        TestRunner.assertTrue(firstHello instanceof E2eeSession.PeerPinned, "First hello pinned");
        E2eeSession.IncomingResult replayedHello = bob.processIncoming(hello);
        TestRunner.assertTrue(
                replayedHello instanceof E2eeSession.Dropped d && "replay".equals(d.reason()),
                "Replayed hello must be dropped");

        alice.processIncoming(bob.createHello("room1"));
        Envelope msg = alice.encryptText("room1", "once only", Set.of("bob"));

        E2eeSession.IncomingResult firstMsg = bob.processIncoming(msg);
        TestRunner.assertTrue(firstMsg instanceof E2eeSession.TextMessage, "First delivery succeeds");

        E2eeSession.IncomingResult replayedMsg = bob.processIncoming(msg);
        TestRunner.assertTrue(
                replayedMsg instanceof E2eeSession.Dropped d && "replay".equals(d.reason()),
                "Replayed text envelope must be dropped");

        // ReplayCache capacity check (2000).
        ReplayCache cache = new ReplayCache();
        for (int i = 0; i < ReplayCache.DEFAULT_CAPACITY + 5; i++) {
            byte[] sig = new byte[] {(byte) (i >>> 24), (byte) (i >>> 16), (byte) (i >>> 8), (byte) i};
            TestRunner.assertTrue(cache.markSeen(sig), "Unique sig " + i + " accepted");
        }
        TestRunner.assertEquals(ReplayCache.DEFAULT_CAPACITY, cache.size(), "ReplayCache capped at 2000");
        TestRunner.assertFalse(cache.contains(new byte[] {0, 0, 0, 0}), "Oldest entry evicted");
        TestRunner.assertTrue(cache.contains(new byte[] {0, 0, (byte) (2004 >>> 8), (byte) 2004}),
                "Newest entry retained");
    }

    private static void testKeyChangeRecordedAndPinnedKept() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob1 = new E2eeSession("bob");
        E2eeSession bob2 = new E2eeSession("bob");

        // Pin Bob's original keys.
        Envelope hello1 = bob1.createHello("room1");
        E2eeSession.IncomingResult pinRes = alice.processIncoming(hello1);
        TestRunner.assertTrue(pinRes instanceof E2eeSession.PeerPinned, "Initial bob hello pinned");
        Keybook.PeerKeys pinnedBefore = alice.getKeybook().getPeer("bob");
        TestRunner.assertNotNull(pinnedBefore, "Bob must be in Keybook");

        // Invalidly signed hello claiming to be Bob must be dropped without recording key-change.
        Envelope badHello = new Envelope(
                Envelope.VERSION,
                "hello",
                "room1",
                "bob",
                System.currentTimeMillis(),
                0L,
                new byte[0],
                hello1.getCt(),
                Map.of(),
                new byte[] {1, 2, 3, 4},
                new byte[0]);
        E2eeSession.IncomingResult badRes = alice.processIncoming(badHello);
        TestRunner.assertTrue(badRes instanceof E2eeSession.Dropped d && "invalid-hello".equals(d.reason()),
                "Invalid-sig hello dropped");
        TestRunner.assertEquals(0L, alice.getKeybook().getKeyChangeEvents().size(),
                "Invalid hello must not record key-change");

        // Validly self-signed hello for "bob" with DIFFERENT keys triggers key-change and keeps pinned keys.
        Envelope hello2 = bob2.createHello("room1");
        E2eeSession.IncomingResult changeRes = alice.processIncoming(hello2);
        TestRunner.assertTrue(changeRes instanceof E2eeSession.KeyChanged,
                "Different keys for pinned peer must emit KeyChanged");
        TestRunner.assertTrue(alice.getKeybook().hasKeyChanged("bob"), "Key-change recorded for bob");
        TestRunner.assertEquals(1L, alice.getKeybook().getKeyChangeEvents().size(), "One key-change event");

        Keybook.KeyChangeEvent event = alice.getKeybook().getKeyChangeEvents().get(0);
        TestRunner.assertArrayEquals(
                Rsa.encodePublicKey(bob1.getRsaKeyPair().getPublic()),
                event.expectedRsaSpki(),
                "Event expected RSA SPKI matches original");
        TestRunner.assertArrayEquals(
                Rsa.encodePublicKey(bob2.getRsaKeyPair().getPublic()),
                event.receivedRsaSpki(),
                "Event received RSA SPKI matches new key");

        Keybook.PeerKeys pinnedAfter = alice.getKeybook().getPeer("bob");
        TestRunner.assertArrayEquals(pinnedBefore.rsaSpki(), pinnedAfter.rsaSpki(),
                "Pinned RSA key must NEVER be overwritten");
        TestRunner.assertArrayEquals(pinnedBefore.ecdsaSpki(), pinnedAfter.ecdsaSpki(),
                "Pinned ECDSA key must NEVER be overwritten");

        // Message signed by bob2 fails verification against pinned bob1 key; bob1 still verifies.
        Envelope fromBob2 = EnvelopeCrypto.encryptTextForRecipients(
                "impostor",
                "room1",
                "bob",
                System.currentTimeMillis(),
                0L,
                Map.of("alice", alice.getRsaKeyPair().getPublic()),
                bob2.getEcdsaKeyPair().getPrivate());
        E2eeSession.IncomingResult impostorRes = alice.processIncoming(fromBob2);
        TestRunner.assertTrue(
                impostorRes instanceof E2eeSession.Dropped d && "invalid-signature".equals(d.reason()),
                "New unaccepted key must fail signature check against pinned key");
    }

    private static void assertInvalidSignature(
            E2eeSession receiver, Envelope tampered, PublicKey senderEcdsaPub, String label) {
        TestRunner.assertThrows(GeneralSecurityException.class,
                () -> EnvelopeCrypto.openText(
                        tampered, receiver.getUserId(), receiver.getRsaKeyPair().getPrivate(), senderEcdsaPub),
                label + " must fail EnvelopeCrypto.openText");
        E2eeSession.IncomingResult res = receiver.processIncoming(tampered);
        TestRunner.assertTrue(res instanceof E2eeSession.Dropped d && "invalid-signature".equals(d.reason()),
                label + " must be dropped as invalid-signature");
    }

    private static Envelope copyWith(
            Envelope orig, byte[] iv, byte[] ct, Map<String, byte[]> wrappedKeys) {
        return new Envelope(
                orig.getVersion(),
                orig.getType(),
                orig.getRoomId(),
                orig.getFrom(),
                orig.getTs(),
                orig.getExpiresAt(),
                iv,
                ct,
                wrappedKeys,
                orig.getSig(),
                orig.getPad());
    }

    /**
     * Real ChatClient + E2eeSession test harness over TCP sockets.
     */
    private static final class TestPeer implements AutoCloseable {
        private final ChatClient client;
        private final E2eeSession session;
        private final BlockingQueue<E2eeSession.TextMessage> messages = new LinkedBlockingQueue<>();
        private final AtomicInteger hellosSent = new AtomicInteger();

        TestPeer(int port, String userId) {
            this.client = new ChatClient("127.0.0.1", port, userId);
            this.client.setAutoReconnect(false);
            this.session = new E2eeSession(userId);
            this.client.addListener(new ChatClientListener() {
                @Override
                public void onEnvelope(Envelope envelope, byte[] rawPayload) {
                    E2eeSession.IncomingResult res = session.processIncoming(envelope);
                    if (res instanceof E2eeSession.PeerPinned pinned && pinned.shouldReplyHello()) {
                        sendHelloQuietly(pinned.roomId());
                    } else if (res instanceof E2eeSession.PeerAlreadyPinned existing && existing.shouldReplyHello()) {
                        sendHelloQuietly(existing.roomId());
                    } else if (res instanceof E2eeSession.TextMessage msg) {
                        messages.offer(msg);
                    }
                }
            });
        }

        void joinAndConnect(String roomId) throws Exception {
            BlockingQueue<Control> joined = new LinkedBlockingQueue<>();
            ChatClientListener listener = new ChatClientListener() {
                @Override
                public void onControl(Control control) {
                    if (Control.OP_PRESENCE.equals(control.getOp())
                            && roomId.equals(control.get("roomId"))) {
                        joined.offer(control);
                    }
                }
            };
            client.addListener(listener);
            client.joinRoom(roomId);
            client.connect();
            Control presence = joined.poll(4000, TimeUnit.MILLISECONDS);
            client.removeListener(listener);
            TestRunner.assertNotNull(presence, "Timed out waiting to join " + roomId);
            sendHelloQuietly(roomId);
        }

        void sendHelloQuietly(String roomId) {
            try {
                client.sendEnvelope(session.createHello(roomId));
                hellosSent.incrementAndGet();
            } catch (Exception e) {
                throw new AssertionError("Failed sending hello", e);
            }
        }

        void awaitPinned(String peerId, long timeoutMs) throws InterruptedException {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                if (session.getKeybook().contains(peerId)) {
                    return;
                }
                Thread.sleep(15);
            }
            throw new AssertionError(session.getUserId() + " timed out waiting to pin " + peerId);
        }

        Envelope sendEncrypted(String roomId, String text, List<String> members) throws Exception {
            Envelope env = session.encryptText(roomId, text, members);
            client.sendEnvelope(env);
            return env;
        }

        E2eeSession.TextMessage awaitTextMessage(long timeoutMs) throws InterruptedException {
            E2eeSession.TextMessage msg = messages.poll(timeoutMs, TimeUnit.MILLISECONDS);
            TestRunner.assertNotNull(msg, session.getUserId() + " timed out waiting for decrypted message");
            return msg;
        }

        @Override
        public void close() {
            client.close();
        }
    }
}
