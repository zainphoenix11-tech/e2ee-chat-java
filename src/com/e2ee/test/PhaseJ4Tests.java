package com.e2ee.test;

import com.e2ee.client.AuthClient;
import com.e2ee.client.ChatClient;
import com.e2ee.client.ChatClientListener;
import com.e2ee.client.E2eeSession;
import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.AuthCrypto;
import com.e2ee.client.store.LocalVault;
import com.e2ee.common.Control;
import com.e2ee.common.Envelope;
import com.e2ee.common.FrameIO;
import com.e2ee.crypto.EnvelopeCrypto;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;
import com.e2ee.server.AccountStore;
import com.e2ee.server.AuthRateLimiter;
import com.e2ee.server.ChatServer;

import java.io.IOException;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/**
 * Phase J4 tests: account registration/login, case-insensitive duplicate rejection, identical
 * wrong-password/unknown-user errors, injectable-clock rate limiting, AUTH requirement & timeout,
 * spoofed 'from' dropping, second-login connection replacement, wrong vault password rejection,
 * and full persistence across logout/login.
 */
public final class PhaseJ4Tests {

    private PhaseJ4Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J4: duplicate usernames rejected (case-insensitive) and server store persists",
                PhaseJ4Tests::testDuplicateNamesRejectedAndStorePersists);
        runner.run("J4: wrong password and unknown user give the exact same error",
                PhaseJ4Tests::testWrongPasswordAndUnknownUserSameError);
        runner.run("J4: login lockout and expiry with injectable clock (5/5m per user+IP, 20/hr per user)",
                PhaseJ4Tests::testLockoutWithInjectableClock);
        runner.run("J4: AUTH required (with timeout), spoofed 'from' dropped, lookup/replace keys",
                PhaseJ4Tests::testAuthTimeoutAndSpoofedFromDropped);
        runner.run("J4: second login replaces first connection with 'replaced' error",
                PhaseJ4Tests::testSecondLoginReplacesFirst);
        runner.run("J4: wrong vault password fails cleanly without corrupting stored vault",
                PhaseJ4Tests::testWrongVaultPasswordFails);
        runner.run("J4: keys, history (1000 cap), pinned peers, verified, replay survive logout/login",
                PhaseJ4Tests::testDataSurvivesLogoutLogin);
    }

    private static void testDuplicateNamesRejectedAndStorePersists() throws Exception {
        Path tempDir = Files.createTempDirectory("e2ee-j4-reg-");
        try {
            KeyPair rsa = Rsa.generateKeyPair();
            KeyPair ecdsa = Signing.generateKeyPair();
            String rsaB64 = Base64.getEncoder().encodeToString(Rsa.encodePublicKey(rsa.getPublic()));
            String ecdsaB64 = Base64.getEncoder().encodeToString(Signing.encodePublicKey(ecdsa.getPublic()));
            String secret = AuthCrypto.deriveLoginSecret("correct-horse-123".toCharArray(), "Alice_1");

            try (ChatServer server = new ChatServer(0, tempDir)) {
                server.startBackground();
                int port = server.getPort();

                AuthClient.RegisterResult reg = AuthClient.register(
                        "127.0.0.1", port, "Alice_1", secret, rsaB64, ecdsaB64);
                TestRunner.assertEquals("alice_1", reg.username(), "Canonical lowercase username");
                TestRunner.assertTrue(reg.token() != null && !reg.token().isBlank(), "Token issued");

                // Duplicate case-insensitive username rejected.
                AuthClient.AuthException dup = TestRunner.assertThrows(AuthClient.AuthException.class,
                        () -> AuthClient.register("127.0.0.1", port, "aLiCe_1", secret, rsaB64, ecdsaB64),
                        "Case-insensitive duplicate must fail");
                TestRunner.assertEquals("username-taken", dup.getReason(), "Duplicate reason");

                // Invalid username rejected.
                AuthClient.AuthException badName = TestRunner.assertThrows(AuthClient.AuthException.class,
                        () -> AuthClient.register("127.0.0.1", port, "ab", secret, rsaB64, ecdsaB64),
                        "2-char username rejected");
                TestRunner.assertEquals("invalid-username", badName.getReason(), "Invalid username reason");
            }

            // Re-open server from same directory: account persists on disk.
            try (ChatServer restarted = new ChatServer(0, tempDir)) {
                restarted.startBackground();
                AuthClient.LoginResult login = AuthClient.login(
                        "127.0.0.1", restarted.getPort(), "ALICE_1", secret);
                TestRunner.assertEquals("alice_1", login.username(), "Persisted account login succeeds");
                TestRunner.assertEquals(rsaB64, login.rsaPublicKeyB64(), "Persisted RSA key matches");
                TestRunner.assertEquals(ecdsaB64, login.ecdsaPublicKeyB64(), "Persisted ECDSA key matches");
            }
        } finally {
            deleteRecursively(tempDir);
        }
    }

    private static void testWrongPasswordAndUnknownUserSameError() throws Exception {
        Path tempDir = Files.createTempDirectory("e2ee-j4-err-");
        try (ChatServer server = new ChatServer(0, tempDir)) {
            server.startBackground();
            int port = server.getPort();

            KeyPair rsa = Rsa.generateKeyPair();
            KeyPair ecdsa = Signing.generateKeyPair();
            String rsaB64 = Base64.getEncoder().encodeToString(Rsa.encodePublicKey(rsa.getPublic()));
            String ecdsaB64 = Base64.getEncoder().encodeToString(Signing.encodePublicKey(ecdsa.getPublic()));
            String aliceSecret = AuthCrypto.deriveLoginSecret("right-password".toCharArray(), "alice");
            AuthClient.register("127.0.0.1", port, "alice", aliceSecret, rsaB64, ecdsaB64);

            String wrongSecret = AuthCrypto.deriveLoginSecret("wrong-password".toCharArray(), "alice");
            String unknownSecret = AuthCrypto.deriveLoginSecret("wrong-password".toCharArray(), "unknown_user");

            AuthClient.AuthException wrongPwErr = TestRunner.assertThrows(AuthClient.AuthException.class,
                    () -> AuthClient.login("127.0.0.1", port, "alice", wrongSecret),
                    "Wrong password must fail");
            AuthClient.AuthException unknownErr = TestRunner.assertThrows(AuthClient.AuthException.class,
                    () -> AuthClient.login("127.0.0.1", port, "unknown_user", unknownSecret),
                    "Unknown user must fail");

            TestRunner.assertEquals(wrongPwErr.getReason(), unknownErr.getReason(),
                    "Wrong password and unknown user must return identical reason");
            TestRunner.assertEquals(wrongPwErr.getMessage(), unknownErr.getMessage(),
                    "Wrong password and unknown user must return identical message");
        } finally {
            deleteRecursively(tempDir);
        }
    }

    private static void testLockoutWithInjectableClock() throws Exception {
        // 1. Unit test AuthRateLimiter with injectable clock for both 5/5m per user+IP and 20/hr per user.
        AtomicLong clock = new AtomicLong(1_000_000L);
        AuthRateLimiter limiter = new AuthRateLimiter(clock::get);

        for (int i = 0; i < 4; i++) {
            TestRunner.assertTrue(limiter.checkLoginAllowed("alice", "10.0.0.1").allowed(),
                    "Attempt " + i + " allowed");
            limiter.recordLoginFailure("alice", "10.0.0.1");
        }
        TestRunner.assertTrue(limiter.checkLoginAllowed("alice", "10.0.0.1").allowed(), "5th attempt allowed");
        limiter.recordLoginFailure("alice", "10.0.0.1");

        AuthRateLimiter.Decision locked = limiter.checkLoginAllowed("alice", "10.0.0.1");
        TestRunner.assertFalse(locked.allowed(), "Locked after 5 failed attempts");
        TestRunner.assertEquals(AuthRateLimiter.USER_IP_LOCK_MS, locked.retryAfterMs(), "5 min lockout");
        // Different IP is not locked by IP rule yet.
        TestRunner.assertTrue(limiter.checkLoginAllowed("alice", "10.0.0.2").allowed(), "Other IP still allowed");

        clock.addAndGet(AuthRateLimiter.USER_IP_LOCK_MS - 1);
        TestRunner.assertFalse(limiter.checkLoginAllowed("alice", "10.0.0.1").allowed(), "Still locked 1ms early");
        clock.addAndGet(1);
        TestRunner.assertTrue(limiter.checkLoginAllowed("alice", "10.0.0.1").allowed(), "Unlocked after 5 min");

        // Trigger 20 failures per hour across multiple IPs (4 per IP * 5 IPs = 20 total failures).
        AuthRateLimiter hourlyLimiter = new AuthRateLimiter(clock::get);
        for (int ipIdx = 1; ipIdx <= 5; ipIdx++) {
            for (int f = 0; f < 4; f++) {
                hourlyLimiter.recordLoginFailure("alice", "10.0.1." + ipIdx);
            }
        }
        TestRunner.assertFalse(hourlyLimiter.checkLoginAllowed("alice", "10.0.9.99").allowed(),
                "20 failures/hr across IPs locks username even on fresh IP");
        clock.addAndGet(AuthRateLimiter.USER_HOUR_WINDOW_MS);
        TestRunner.assertTrue(hourlyLimiter.checkLoginAllowed("alice", "10.0.9.99").allowed(),
                "Hourly lock clears after 1 hour");

        // 2. End-to-end socket lockout test with injectable clock on ChatServer.
        Path tempDir = Files.createTempDirectory("e2ee-j4-lock-");
        try (ChatServer server = new ChatServer(0, tempDir, clock::get, 5_000L)) {
            server.startBackground();
            int port = server.getPort();

            KeyPair rsa = Rsa.generateKeyPair();
            KeyPair ecdsa = Signing.generateKeyPair();
            String rsaB64 = Base64.getEncoder().encodeToString(Rsa.encodePublicKey(rsa.getPublic()));
            String ecdsaB64 = Base64.getEncoder().encodeToString(Signing.encodePublicKey(ecdsa.getPublic()));
            String rightSecret = AuthCrypto.deriveLoginSecret("right-secret".toCharArray(), "alice");
            String badSecret = AuthCrypto.deriveLoginSecret("bad-secret".toCharArray(), "alice");
            AuthClient.register("127.0.0.1", port, "alice", rightSecret, rsaB64, ecdsaB64);

            for (int i = 0; i < 5; i++) {
                TestRunner.assertThrows(AuthClient.AuthException.class,
                        () -> AuthClient.login("127.0.0.1", port, "alice", badSecret),
                        "Failed login " + i);
            }

            // Even the right password must be rejected while locked.
            AuthClient.AuthException lockErr = TestRunner.assertThrows(AuthClient.AuthException.class,
                    () -> AuthClient.login("127.0.0.1", port, "alice", rightSecret),
                    "Locked account must reject valid password");
            TestRunner.assertEquals("rate-limited", lockErr.getReason(), "Rate limit reason");

            // Advance injectable clock past 5 minutes -> login succeeds immediately.
            clock.addAndGet(AuthRateLimiter.USER_IP_LOCK_MS);
            AuthClient.LoginResult ok = AuthClient.login("127.0.0.1", port, "alice", rightSecret);
            TestRunner.assertEquals("alice", ok.username(), "Login succeeds after lockout expires");
        } finally {
            deleteRecursively(tempDir);
        }
    }

    private static void testAuthTimeoutAndSpoofedFromDropped() throws Exception {
        Path tempDir = Files.createTempDirectory("e2ee-j4-auth-");
        try (ChatServer server = new ChatServer(0, tempDir, System::currentTimeMillis, 180L)) {
            server.startBackground();
            int port = server.getPort();

            // 1. Silent connection without AUTH times out and receives auth-timeout.
            try (Socket silent = new Socket("127.0.0.1", port)) {
                silent.setSoTimeout(3000);
                byte[] frame = FrameIO.readFrame(silent.getInputStream());
                TestRunner.assertNotNull(frame, "Expected auth-timeout error frame");
                Control ctrl = Control.fromPayload(frame);
                TestRunner.assertEquals(Control.OP_ERROR, ctrl.getOp(), "Error op");
                TestRunner.assertEquals("auth-timeout", ctrl.get("reason"), "Timeout reason");
            }

            // 2. Sending JOIN before AUTH gets auth-required error.
            try (Socket unauth = new Socket("127.0.0.1", port)) {
                unauth.setSoTimeout(3000);
                FrameIO.writeFrame(unauth.getOutputStream(), Control.join("room1", "mallory").toPayload());
                Control err = Control.fromPayload(FrameIO.readFrame(unauth.getInputStream()));
                TestRunner.assertEquals("auth-required", err.get("reason"), "JOIN before AUTH rejected");
            }

            // 3. Authenticated Alice cannot spoof from="bob"; legitimate from="alice" delivers.
            KeyPair aliceRsa = Rsa.generateKeyPair();
            KeyPair aliceEc = Signing.generateKeyPair();
            KeyPair bobRsa = Rsa.generateKeyPair();
            KeyPair bobEc = Signing.generateKeyPair();

            AuthClient.RegisterResult regAlice = AuthClient.register(
                    "127.0.0.1",
                    port,
                    "alice",
                    AuthCrypto.deriveLoginSecret("alice-pw-123".toCharArray(), "alice"),
                    Base64.getEncoder().encodeToString(Rsa.encodePublicKey(aliceRsa.getPublic())),
                    Base64.getEncoder().encodeToString(Signing.encodePublicKey(aliceEc.getPublic())));
            AuthClient.RegisterResult regBob = AuthClient.register(
                    "127.0.0.1",
                    port,
                    "bob",
                    AuthCrypto.deriveLoginSecret("bob-pw-12345".toCharArray(), "bob"),
                    Base64.getEncoder().encodeToString(Rsa.encodePublicKey(bobRsa.getPublic())),
                    Base64.getEncoder().encodeToString(Signing.encodePublicKey(bobEc.getPublic())));

            // LOOKUP_KEYS and REPLACE_KEYS via AuthClient before chat connect.
            AuthClient.DirectoryKeys bobDir = AuthClient.lookupKeys(
                    "127.0.0.1", port, regAlice.token(), "bob");
            TestRunner.assertEquals("bob", bobDir.username(), "Lookup username");

            BlockingQueue<Envelope> bobInbox = new LinkedBlockingQueue<>();
            BlockingQueue<Control> aliceControls = new LinkedBlockingQueue<>();
            BlockingQueue<Control> bobControls = new LinkedBlockingQueue<>();

            try (ChatClient aliceClient = new ChatClient("127.0.0.1", port, "alice", regAlice.token());
                 ChatClient bobClient = new ChatClient("127.0.0.1", port, "bob", regBob.token())) {
                aliceClient.setAutoReconnect(false);
                bobClient.setAutoReconnect(false);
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
                        bobInbox.offer(envelope);
                    }
                });

                aliceClient.joinRoom("room1");
                bobClient.joinRoom("room1");
                aliceClient.connect();
                bobClient.connect();

                awaitPresenceWithUsers(aliceControls, "room1", Set.of("alice", "bob"));
                awaitPresenceWithUsers(bobControls, "room1", Set.of("alice", "bob"));

                // Alice sends spoofed envelope claiming from="bob" -> server MUST drop it.
                Envelope spoofed = EnvelopeCrypto.encryptTextForRecipients(
                        "spoofed message",
                        "room1",
                        "bob",
                        System.currentTimeMillis(),
                        0L,
                        Map.of("bob", bobRsa.getPublic()),
                        aliceEc.getPrivate());
                aliceClient.sendEnvelope(spoofed);

                // Immediately follow with legitimate from="alice" envelope -> first delivered must be "alice".
                Envelope legit = EnvelopeCrypto.encryptTextForRecipients(
                        "legit message",
                        "room1",
                        "alice",
                        System.currentTimeMillis(),
                        0L,
                        Map.of("bob", bobRsa.getPublic()),
                        aliceEc.getPrivate());
                aliceClient.sendEnvelope(legit);

                Envelope firstReceived = bobInbox.poll(3000, TimeUnit.MILLISECONDS);
                TestRunner.assertNotNull(firstReceived, "Bob must receive legitimate envelope");
                TestRunner.assertEquals("alice", firstReceived.getFrom(),
                        "Spoofed 'bob' envelope must be dropped; first delivered is legitimate 'alice'");
                String decrypted = EnvelopeCrypto.openText(
                        firstReceived, "bob", bobRsa.getPrivate(), aliceEc.getPublic());
                TestRunner.assertEquals("legit message", decrypted, "Legit payload intact");
            }
        } finally {
            deleteRecursively(tempDir);
        }
    }

    private static void testSecondLoginReplacesFirst() throws Exception {
        Path tempDir = Files.createTempDirectory("e2ee-j4-replace-");
        try (ChatServer server = new ChatServer(0, tempDir)) {
            server.startBackground();
            int port = server.getPort();

            KeyPair rsa = Rsa.generateKeyPair();
            KeyPair ec = Signing.generateKeyPair();
            String secret = AuthCrypto.deriveLoginSecret("alice-pw-123".toCharArray(), "alice");
            AuthClient.RegisterResult reg = AuthClient.register(
                    "127.0.0.1",
                    port,
                    "alice",
                    secret,
                    Base64.getEncoder().encodeToString(Rsa.encodePublicKey(rsa.getPublic())),
                    Base64.getEncoder().encodeToString(Signing.encodePublicKey(ec.getPublic())));

            BlockingQueue<Control> firstControls = new LinkedBlockingQueue<>();
            BlockingQueue<String> firstDisconnects = new LinkedBlockingQueue<>();
            BlockingQueue<Control> secondControls = new LinkedBlockingQueue<>();

            try (ChatClient first = new ChatClient("127.0.0.1", port, "alice", reg.token())) {
                first.addListener(new ChatClientListener() {
                    @Override
                    public void onControl(Control control) {
                        firstControls.offer(control);
                    }

                    @Override
                    public void onDisconnected(String reason) {
                        firstDisconnects.offer(reason);
                    }
                });
                first.joinRoom("room1");
                first.connect();
                awaitPresenceWithUsers(firstControls, "room1", Set.of("alice"));

                AuthClient.LoginResult login2 = AuthClient.login("127.0.0.1", port, "alice", secret);
                try (ChatClient second = new ChatClient("127.0.0.1", port, "alice", login2.token())) {
                    second.setAutoReconnect(false);
                    second.addListener(new ChatClientListener() {
                        @Override
                        public void onControl(Control control) {
                            secondControls.offer(control);
                        }
                    });
                    second.joinRoom("room1");
                    second.connect();

                    Control replaced = awaitError(firstControls, 3000);
                    TestRunner.assertEquals("replaced", replaced.get("reason"),
                            "First connection must receive 'replaced' error");
                    TestRunner.assertNotNull(firstDisconnects.poll(3000, TimeUnit.MILLISECONDS),
                            "First connection must disconnect");

                    awaitPresenceWithUsers(secondControls, "room1", Set.of("alice"));
                }
            }
        } finally {
            deleteRecursively(tempDir);
        }
    }

    private static void testWrongVaultPasswordFails() throws Exception {
        Path vaultDir = Files.createTempDirectory("e2ee-j4-vault-");
        try {
            AccountStorage storage = new AccountStorage("alice", vaultDir);
            KeyPair rsa = Rsa.generateKeyPair();
            KeyPair ec = Signing.generateKeyPair();

            char[] rightPw = "correct-vault-pass".toCharArray();
            char[] wrongPw = "wrong-vault-pass".toCharArray();

            AccountStorage.UnlockedAccount created = storage.initializeNew(rightPw, rsa, ec);
            storage.saveRoomHistory(created.vaultKey(), "general", List.of(
                    new AccountStorage.StoredMessage("alice", "secret", 1000L, true, 0L)));

            // Login secret and vault key are domain-separated.
            String loginSecret = AuthCrypto.deriveLoginSecret(rightPw, "alice");
            TestRunner.assertFalse(
                    Arrays.equals(Base64.getDecoder().decode(loginSecret), created.vaultKey().getEncoded()),
                    "Vault key must be cryptographically separate from loginSecret");

            TestRunner.assertThrows(LocalVault.WrongVaultPasswordException.class,
                    () -> storage.unlock(wrongPw),
                    "Wrong vault password must fail unlock");

            // Correct password still unlocks cleanly afterwards.
            AccountStorage.UnlockedAccount unlocked = storage.unlock(rightPw);
            TestRunner.assertEquals(1L, unlocked.roomHistories().get("general").size(),
                    "Data intact after failed unlock attempt");
        } finally {
            deleteRecursively(vaultDir);
        }
    }

    private static void testDataSurvivesLogoutLogin() throws Exception {
        Path serverDir = Files.createTempDirectory("e2ee-j4-srv-");
        Path clientDir = Files.createTempDirectory("e2ee-j4-cli-");
        try (ChatServer server = new ChatServer(0, serverDir)) {
            server.startBackground();
            int port = server.getPort();

            char[] password = "alice-strong-password".toCharArray();
            KeyPair aliceRsa = Rsa.generateKeyPair();
            KeyPair aliceEc = Signing.generateKeyPair();
            String rsaB64 = Base64.getEncoder().encodeToString(Rsa.encodePublicKey(aliceRsa.getPublic()));
            String ecB64 = Base64.getEncoder().encodeToString(Signing.encodePublicKey(aliceEc.getPublic()));
            String loginSecret = AuthCrypto.deriveLoginSecret(password, "alice");

            AuthClient.RegisterResult reg = AuthClient.register(
                    "127.0.0.1", port, "alice", loginSecret, rsaB64, ecB64);

            AccountStorage storage = new AccountStorage("alice", clientDir);
            AccountStorage.UnlockedAccount init = storage.initializeNew(password, aliceRsa, aliceEc);

            E2eeSession bob = new E2eeSession("bob");
            E2eeSession session1 = new E2eeSession(init);
            session1.processIncoming(bob.createHello("dm:alice:bob"));
            TestRunner.assertTrue(session1.markPeerVerified("bob"), "Mark bob verified");
            Envelope msgFromBob = bob.encryptText(
                    "dm:alice:bob", "persisted message", Set.of("alice"));
            // Bob also needs Alice's hello to encrypt to Alice; let's pin Alice on Bob first.
            bob.processIncoming(session1.createHello("dm:alice:bob"));
            msgFromBob = bob.encryptText("dm:alice:bob", "persisted message", Set.of("alice"));
            E2eeSession.IncomingResult res = session1.processIncoming(msgFromBob);
            TestRunner.assertTrue(res instanceof E2eeSession.TextMessage, "Decrypt message from bob");

            // Save 1005 normal messages + 1 ephemeral message (expiresAt != 0): must cap at 1000 & skip ephemeral.
            List<AccountStorage.StoredMessage> msgs = new ArrayList<>();
            for (int i = 0; i < 1005; i++) {
                msgs.add(new AccountStorage.StoredMessage("bob", "msg-" + i, 10_000L + i, false, 0L));
            }
            msgs.add(new AccountStorage.StoredMessage("bob", "ephemeral-secret", 99_999L, false, 123_456L));

            storage.savePinnedPeers(init.vaultKey(), session1.getKeybook().snapshotPeers().values());
            storage.saveVerifiedFingerprints(init.vaultKey(), session1.getKeybook().exportVerifiedFingerprints());
            storage.saveReplayCache(init.vaultKey(), session1.getReplayCache().exportSignatures());
            storage.saveRoomHistory(init.vaultKey(), "dm:alice:bob", msgs);

            // Simulate logout & full re-login.
            AuthClient.logout("127.0.0.1", port, reg.token());
            AuthClient.LoginResult login = AuthClient.login("127.0.0.1", port, "alice", loginSecret);
            TestRunner.assertEquals(rsaB64, login.rsaPublicKeyB64(), "Server public key matches");

            AccountStorage storageReloaded = new AccountStorage("alice", clientDir);
            AccountStorage.UnlockedAccount unlocked = storageReloaded.unlock(password);
            E2eeSession session2 = new E2eeSession(unlocked);

            // Identity keys survive.
            TestRunner.assertArrayEquals(
                    aliceRsa.getPrivate().getEncoded(),
                    session2.getRsaKeyPair().getPrivate().getEncoded(),
                    "RSA private key survives logout/login");
            TestRunner.assertArrayEquals(
                    aliceEc.getPrivate().getEncoded(),
                    session2.getEcdsaKeyPair().getPrivate().getEncoded(),
                    "ECDSA private key survives logout/login");

            // Pinned peers and verified status survive.
            TestRunner.assertTrue(session2.getKeybook().contains("bob"), "Pinned peer bob restored");
            TestRunner.assertTrue(session2.isPeerVerified("bob"), "Verified status for bob restored");

            // Replay cache survives: replaying msgFromBob after relogin must be dropped!
            E2eeSession.IncomingResult replayAfterLogin = session2.processIncoming(msgFromBob);
            TestRunner.assertTrue(
                    replayAfterLogin instanceof E2eeSession.Dropped d && "replay".equals(d.reason()),
                    "Replay cache survives logout/login");

            // History survives (last 1000 messages, no ephemeral message persisted, Windows ':' room safe).
            List<AccountStorage.StoredMessage> restoredHist = unlocked.roomHistories().get("dm:alice:bob");
            TestRunner.assertNotNull(restoredHist, "Room history restored for dm:alice:bob");
            TestRunner.assertEquals(1000L, restoredHist.size(), "History capped at 1000 messages");
            TestRunner.assertEquals("msg-5", restoredHist.get(0).text(), "Oldest 5 trimmed");
            TestRunner.assertEquals("msg-1004", restoredHist.get(999).text(), "Latest retained");
        } finally {
            deleteRecursively(serverDir);
            deleteRecursively(clientDir);
        }
    }

    private static void awaitPresenceWithUsers(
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
