package com.e2ee.test;

import com.e2ee.client.AuthClient;
import com.e2ee.client.ChatClient;
import com.e2ee.client.ChatClientListener;
import com.e2ee.client.E2eeSession;
import com.e2ee.client.store.AuthCrypto;
import com.e2ee.common.Envelope;
import com.e2ee.common.TlsSocketFactory;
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
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * Phase J13 tests: Optional TLS transport via {@code SSLServerSocket} / {@code SSLSocket}
 * using a {@code keytool} self-signed certificate (disabled by default).
 */
public final class PhaseJ13Tests {

    private PhaseJ13Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J13: TLS disabled by default so plain localhost keeps working",
                PhaseJ13Tests::testTlsDisabledByDefault);
        runner.run("J13: optional TLS with keytool self-signed cert, truststore, and E2EE round trip",
                PhaseJ13Tests::testTlsHandshakeAndE2eeRoundTrip);
        runner.run("J13: TLS system property parsing",
                PhaseJ13Tests::testTlsPropertyParsing);
    }

    private static void testTlsDisabledByDefault() throws Exception {
        Path tempDir = Files.createTempDirectory("e2ee-j13-plain-");
        try (ChatServer server = new ChatServer(0, tempDir)) {
            server.startBackground();
            int port = server.getPort();
            TestRunner.assertTrue(!server.isTlsEnabled(), "Server TLS must be disabled by default");
            TestRunner.assertTrue(
                    !TlsSocketFactory.ClientTlsConfig.fromProperties().enabled(),
                    "Client TLS must be disabled by default");

            KeyPair rsa = Rsa.generateKeyPair();
            KeyPair ecdsa = Signing.generateKeyPair();
            String rsaB64 = Base64.getEncoder().encodeToString(Rsa.encodePublicKey(rsa.getPublic()));
            String ecdsaB64 = Base64.getEncoder().encodeToString(Signing.encodePublicKey(ecdsa.getPublic()));
            String secret = AuthCrypto.deriveLoginSecret("pw123456".toCharArray(), "alice");

            AuthClient.RegisterResult reg = AuthClient.register(
                    "127.0.0.1", port, "alice", secret, rsaB64, ecdsaB64);
            TestRunner.assertEquals("alice", reg.username(), "Plain localhost register must work");
            AuthClient.logout("127.0.0.1", port, reg.token());
        } finally {
            deleteTree(tempDir);
        }
    }

    private static void testTlsHandshakeAndE2eeRoundTrip() throws Exception {
        Path tempDir = Files.createTempDirectory("e2ee-j13-tls-");
        try {
            Path dataDir = tempDir.resolve("server-data");
            Path keystore = tempDir.resolve("server.p12");
            Path certFile = tempDir.resolve("server.cer");
            Path truststore = tempDir.resolve("truststore.p12");
            char[] storePass = "testpass123".toCharArray();

            generateSelfSignedKeystoreAndTruststore(keystore, certFile, truststore, "testpass123");

            TlsSocketFactory.ServerTlsConfig serverTls =
                    TlsSocketFactory.ServerTlsConfig.fromKeystore(keystore, storePass, storePass);

            try (ChatServer server = new ChatServer(0, dataDir, serverTls)) {
                server.startBackground();
                int port = server.getPort();
                TestRunner.assertTrue(server.isTlsEnabled(), "Server TLS must report enabled");

                // 1. Plain TCP client must fail against SSLServerSocket.
                TestRunner.assertThrows(IOException.class, () -> {
                    AuthClient.login("127.0.0.1", port, "alice", "invalid",
                            TlsSocketFactory.ClientTlsConfig.disabled());
                }, "Plain TCP client must not connect to TLS server");

                // 2. TLS client without truststore and without trustSelfSigned must reject self-signed cert.
                TlsSocketFactory.ClientTlsConfig strictDefaultTrust =
                        withProperty("e2ee.tls.enabled", "true", TlsSocketFactory.ClientTlsConfig::fromProperties);
                TestRunner.assertThrows(IOException.class, () -> {
                    AuthClient.login("127.0.0.1", port, "alice", "invalid", strictDefaultTrust);
                }, "Default JVM truststore must reject untrusted self-signed cert");

                // 3. TLS client with explicit truststore succeeds for AuthClient + ChatClient E2EE.
                TlsSocketFactory.ClientTlsConfig truststoreTls =
                        TlsSocketFactory.ClientTlsConfig.withTruststore(truststore, storePass);

                E2eeSession aliceSession = new E2eeSession("alice");
                E2eeSession bobSession = new E2eeSession("bob");

                String aliceSecret = AuthCrypto.deriveLoginSecret("alicepass".toCharArray(), "alice");
                String bobSecret = AuthCrypto.deriveLoginSecret("bobpass".toCharArray(), "bob");

                AuthClient.RegisterResult aliceReg = AuthClient.register(
                        "127.0.0.1", port, "alice", aliceSecret,
                        Base64.getEncoder().encodeToString(Rsa.encodePublicKey(aliceSession.getRsaKeyPair().getPublic())),
                        Base64.getEncoder().encodeToString(Signing.encodePublicKey(aliceSession.getEcdsaKeyPair().getPublic())),
                        truststoreTls);

                AuthClient.RegisterResult bobReg = AuthClient.register(
                        "127.0.0.1", port, "bob", bobSecret,
                        Base64.getEncoder().encodeToString(Rsa.encodePublicKey(bobSession.getRsaKeyPair().getPublic())),
                        Base64.getEncoder().encodeToString(Signing.encodePublicKey(bobSession.getEcdsaKeyPair().getPublic())),
                        truststoreTls);

                // Verify trustSelfSigned() also works on AuthClient.login.
                AuthClient.LoginResult bobLogin = AuthClient.login(
                        "127.0.0.1", port, "bob", bobSecret,
                        TlsSocketFactory.ClientTlsConfig.trustingSelfSigned());
                AuthClient.logout("127.0.0.1", port, bobReg.token(), truststoreTls);

                BlockingQueue<String> bobTexts = new LinkedBlockingQueue<>();
                CountDownLatch aliceReady = new CountDownLatch(1);
                CountDownLatch bobReady = new CountDownLatch(1);
                CountDownLatch bobPinnedAlice = new CountDownLatch(1);
                CountDownLatch alicePinnedBob = new CountDownLatch(1);

                try (ChatClient aliceClient = new ChatClient(
                        "127.0.0.1", port, "alice", aliceReg.token(), truststoreTls);
                     ChatClient bobClient = new ChatClient(
                             "127.0.0.1", port, "bob", bobLogin.token(), truststoreTls)) {

                    aliceClient.setAutoReconnect(false);
                    bobClient.setAutoReconnect(false);

                    aliceClient.addListener(new ChatClientListener() {
                        @Override
                        public void onConnected() {
                            aliceReady.countDown();
                        }

                        @Override
                        public void onControl(com.e2ee.common.Control control) {
                            if (com.e2ee.common.Control.OP_PRESENCE.equals(control.getOp())) {
                                try {
                                    aliceClient.sendEnvelope(aliceSession.createHello("general"));
                                } catch (Exception ignored) {
                                }
                            }
                        }

                        @Override
                        public void onEnvelope(Envelope envelope, byte[] rawPayload) {
                            try {
                                E2eeSession.IncomingResult res = aliceSession.processIncoming(envelope);
                                if (res instanceof E2eeSession.PeerPinned pinned) {
                                    if (pinned.shouldReplyHello()) {
                                        aliceClient.sendEnvelope(aliceSession.createHello("general"));
                                    }
                                    alicePinnedBob.countDown();
                                } else if (res instanceof E2eeSession.PeerAlreadyPinned already) {
                                    if (already.shouldReplyHello()) {
                                        aliceClient.sendEnvelope(aliceSession.createHello("general"));
                                    }
                                    alicePinnedBob.countDown();
                                }
                            } catch (Exception ignored) {
                            }
                        }
                    });

                    bobClient.addListener(new ChatClientListener() {
                        @Override
                        public void onConnected() {
                            bobReady.countDown();
                        }

                        @Override
                        public void onControl(com.e2ee.common.Control control) {
                            if (com.e2ee.common.Control.OP_PRESENCE.equals(control.getOp())) {
                                try {
                                    bobClient.sendEnvelope(bobSession.createHello("general"));
                                } catch (Exception ignored) {
                                }
                            }
                        }

                        @Override
                        public void onEnvelope(Envelope envelope, byte[] rawPayload) {
                            try {
                                E2eeSession.IncomingResult res = bobSession.processIncoming(envelope);
                                if (res instanceof E2eeSession.PeerPinned pinned) {
                                    if (pinned.shouldReplyHello()) {
                                        bobClient.sendEnvelope(bobSession.createHello("general"));
                                    }
                                    bobPinnedAlice.countDown();
                                } else if (res instanceof E2eeSession.PeerAlreadyPinned already) {
                                    if (already.shouldReplyHello()) {
                                        bobClient.sendEnvelope(bobSession.createHello("general"));
                                    }
                                    bobPinnedAlice.countDown();
                                } else if (res instanceof E2eeSession.TextMessage msg) {
                                    bobTexts.offer(msg.text());
                                }
                            } catch (Exception ignored) {
                            }
                        }
                    });

                    aliceClient.joinRoom("general");
                    bobClient.joinRoom("general");
                    aliceClient.connect();
                    bobClient.connect();

                    TestRunner.assertTrue(aliceReady.await(5, TimeUnit.SECONDS), "Alice TLS connect");
                    TestRunner.assertTrue(bobReady.await(5, TimeUnit.SECONDS), "Bob TLS connect");
                    TestRunner.assertTrue(alicePinnedBob.await(5, TimeUnit.SECONDS), "Alice pinned Bob over TLS");
                    TestRunner.assertTrue(bobPinnedAlice.await(5, TimeUnit.SECONDS), "Bob pinned Alice over TLS");

                    Envelope encrypted = aliceSession.encryptText("general", "Hello over TLS + E2EE!", List.of("bob"));
                    aliceClient.sendEnvelope(encrypted);

                    String received = bobTexts.poll(5, TimeUnit.SECONDS);
                    TestRunner.assertEquals("Hello over TLS + E2EE!", received,
                            "Bob must decrypt E2EE message sent over SSLSocket");
                }
            }
        } finally {
            deleteTree(tempDir);
        }
    }

    private static void testTlsPropertyParsing() throws Exception {
        String oldEnabled = System.getProperty(TlsSocketFactory.PROP_TLS_ENABLED);
        String oldKs = System.getProperty(TlsSocketFactory.PROP_KEYSTORE);
        String oldKsPass = System.getProperty(TlsSocketFactory.PROP_KEYSTORE_PASS);
        String oldTs = System.getProperty(TlsSocketFactory.PROP_TRUSTSTORE);
        String oldTsPass = System.getProperty(TlsSocketFactory.PROP_TRUSTSTORE_PASS);
        String oldTrustAll = System.getProperty(TlsSocketFactory.PROP_TRUST_ALL);
        try {
            System.clearProperty(TlsSocketFactory.PROP_TLS_ENABLED);
            System.clearProperty(TlsSocketFactory.PROP_KEYSTORE);
            System.clearProperty(TlsSocketFactory.PROP_KEYSTORE_PASS);
            System.clearProperty(TlsSocketFactory.PROP_TRUSTSTORE);
            System.clearProperty(TlsSocketFactory.PROP_TRUSTSTORE_PASS);
            System.clearProperty(TlsSocketFactory.PROP_TRUST_ALL);

            TestRunner.assertTrue(!TlsSocketFactory.ServerTlsConfig.fromProperties().enabled(),
                    "Server TLS properties disabled by default");
            TestRunner.assertTrue(!TlsSocketFactory.ClientTlsConfig.fromProperties().enabled(),
                    "Client TLS properties disabled by default");

            System.setProperty(TlsSocketFactory.PROP_TLS_ENABLED, "true");
            System.setProperty(TlsSocketFactory.PROP_KEYSTORE, "server.p12");
            System.setProperty(TlsSocketFactory.PROP_KEYSTORE_PASS, "secret");
            TlsSocketFactory.ServerTlsConfig serverCfg = TlsSocketFactory.ServerTlsConfig.fromProperties();
            TestRunner.assertTrue(serverCfg.enabled(), "Server TLS enabled from properties");
            TestRunner.assertEquals(Path.of("server.p12"), serverCfg.keystorePath(), "Keystore path parsed");

            System.setProperty(TlsSocketFactory.PROP_TRUSTSTORE, "truststore.p12");
            System.setProperty(TlsSocketFactory.PROP_TRUSTSTORE_PASS, "tspass");
            TlsSocketFactory.ClientTlsConfig clientCfg = TlsSocketFactory.ClientTlsConfig.fromProperties();
            TestRunner.assertTrue(clientCfg.enabled(), "Client TLS enabled from properties");
            TestRunner.assertEquals(Path.of("truststore.p12"), clientCfg.truststorePath(), "Truststore path parsed");
            TestRunner.assertTrue(!clientCfg.trustSelfSigned(), "Truststore mode does not enable trustSelfSigned");
        } finally {
            restoreProperty(TlsSocketFactory.PROP_TLS_ENABLED, oldEnabled);
            restoreProperty(TlsSocketFactory.PROP_KEYSTORE, oldKs);
            restoreProperty(TlsSocketFactory.PROP_KEYSTORE_PASS, oldKsPass);
            restoreProperty(TlsSocketFactory.PROP_TRUSTSTORE, oldTs);
            restoreProperty(TlsSocketFactory.PROP_TRUSTSTORE_PASS, oldTsPass);
            restoreProperty(TlsSocketFactory.PROP_TRUST_ALL, oldTrustAll);
        }
    }

    private static <T> T withProperty(String key, String value, java.util.function.Supplier<T> action) {
        String prev = System.getProperty(key);
        System.setProperty(key, value);
        try {
            return action.get();
        } finally {
            restoreProperty(key, prev);
        }
    }

    private static void restoreProperty(String key, String previous) {
        if (previous == null) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, previous);
        }
    }

    private static void generateSelfSignedKeystoreAndTruststore(
            Path keystore, Path certFile, Path truststore, String pass) throws Exception {
        String keytool = findKeytool();
        runTool(
                keytool,
                "-genkeypair",
                "-alias", "e2ee-server",
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12",
                "-keystore", keystore.toString(),
                "-storepass", pass,
                "-keypass", pass,
                "-dname", "CN=localhost",
                "-ext", "SAN=dns:localhost,ip:127.0.0.1",
                "-validity", "1");

        runTool(
                keytool,
                "-exportcert",
                "-alias", "e2ee-server",
                "-keystore", keystore.toString(),
                "-storepass", pass,
                "-rfc",
                "-file", certFile.toString());

        runTool(
                keytool,
                "-importcert",
                "-noprompt",
                "-alias", "e2ee-server",
                "-file", certFile.toString(),
                "-keystore", truststore.toString(),
                "-storetype", "PKCS12",
                "-storepass", pass);
    }

    private static String findKeytool() {
        String javaHome = System.getProperty("java.home");
        Path exe = Path.of(javaHome, "bin", "keytool.exe");
        if (Files.isExecutable(exe)) {
            return exe.toString();
        }
        Path bin = Path.of(javaHome, "bin", "keytool");
        if (Files.isExecutable(bin)) {
            return bin.toString();
        }
        return "keytool";
    }

    private static void runTool(String... cmd) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String output = new String(p.getInputStream().readAllBytes());
        boolean finished = p.waitFor(30, TimeUnit.SECONDS);
        if (!finished || p.exitValue() != 0) {
            throw new IOException("keytool failed (exit " + (finished ? p.exitValue() : -1) + "): " + output);
        }
    }

    private static void deleteTree(Path root) throws IOException {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                    // Best-effort cleanup in test temp directory.
                }
            });
        }
    }
}
