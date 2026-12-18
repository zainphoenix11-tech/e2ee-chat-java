package com.e2ee.test;

import com.e2ee.client.E2eeSession;
import com.e2ee.client.LanDiscovery;
import com.e2ee.client.P2PPeerTransport;
import com.e2ee.common.Envelope;
import com.e2ee.crypto.Fingerprint;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;

import java.net.InetAddress;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * Phase J11 tests: P2P LAN mode (Spec 4.3) — signed UDP discovery announcements, tampering/forgery
 * rejection, direct TCP E2EE handshake over loopback, and round-trip encrypted messaging.
 */
public final class PhaseJ11Tests {

    private PhaseJ11Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J11: LAN announcement signing, parsing, and tamper rejection",
                PhaseJ11Tests::testAnnouncementSigningAndParsing);
        runner.run("J11: direct P2P TCP E2EE handshake and messaging over loopback",
                PhaseJ11Tests::testDirectHandshakeAndMessagingOverLoopback);
        runner.run("J11: P2P key-change blocking and spoofed sender drop",
                PhaseJ11Tests::testP2pKeyChangeAndSpoofRejection);
        runner.run("J11: LanDiscovery multicast lifecycle and loopback discovery",
                PhaseJ11Tests::testLanDiscoveryLifecycle);
    }

    private static void testAnnouncementSigningAndParsing() throws Exception {
        KeyPair rsa = Rsa.generateKeyPair();
        KeyPair ecdsa = Signing.generateKeyPair();
        long now = 1_700_000_000_000L;

        byte[] packet = LanDiscovery.encodeSignedAnnouncement(
                "alice", "Alice LAN", 54321, rsa.getPublic(), ecdsa.getPublic(), ecdsa.getPrivate(), now);

        LanDiscovery.Announcement parsed = LanDiscovery.parseAndVerifyAnnouncement(
                packet, packet.length, now + 5_000L, LanDiscovery.MAX_CLOCK_SKEW_MS);
        TestRunner.assertNotNull(parsed, "Valid signed announcement must parse");
        TestRunner.assertEquals("alice", parsed.userId(), "userId matches");
        TestRunner.assertEquals("Alice LAN", parsed.displayName(), "displayName matches");
        TestRunner.assertEquals(54321, parsed.tcpPort(), "tcpPort matches");
        TestRunner.assertEquals(now, parsed.ts(), "timestamp matches");
        TestRunner.assertEquals(rsa.getPublic(), parsed.rsaPublicKey(), "RSA public key matches");
        TestRunner.assertEquals(ecdsa.getPublic(), parsed.ecdsaPublicKey(), "ECDSA public key matches");

        // Tampering any signed field (or signature) must fail verification.
        byte[] tamperedHeader = packet.clone();
        tamperedHeader[0] = 'X';
        TestRunner.assertTrue(
                LanDiscovery.parseAndVerifyAnnouncement(tamperedHeader, tamperedHeader.length) == null,
                "Bad magic rejected");

        byte[] tamperedBody = packet.clone();
        tamperedBody[12] ^= 0x01;
        TestRunner.assertTrue(
                LanDiscovery.parseAndVerifyAnnouncement(tamperedBody, tamperedBody.length) == null,
                "Tampered body rejected");

        byte[] tamperedSig = packet.clone();
        tamperedSig[tamperedSig.length - 1] ^= 0x55;
        TestRunner.assertTrue(
                LanDiscovery.parseAndVerifyAnnouncement(tamperedSig, tamperedSig.length) == null,
                "Tampered signature rejected");

        // Trailing bytes rejected.
        byte[] trailing = Arrays.copyOf(packet, packet.length + 1);
        trailing[trailing.length - 1] = 0x7F;
        TestRunner.assertTrue(
                LanDiscovery.parseAndVerifyAnnouncement(trailing, trailing.length) == null,
                "Trailing bytes rejected");

        // Stale announcement rejected by clock skew check.
        TestRunner.assertTrue(
                LanDiscovery.parseAndVerifyAnnouncement(
                        packet, packet.length, now + LanDiscovery.MAX_CLOCK_SKEW_MS + 1_000L,
                        LanDiscovery.MAX_CLOCK_SKEW_MS) == null,
                "Stale announcement beyond skew rejected");

        // Invalid TCP port rejected at encode time.
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> LanDiscovery.encodeSignedAnnouncement(
                        "alice", "alice", 0, rsa.getPublic(), ecdsa.getPublic(), ecdsa.getPrivate(), now),
                "Port 0 rejected");
    }

    private static void testDirectHandshakeAndMessagingOverLoopback() throws Exception {
        E2eeSession aliceSession = new E2eeSession("alice");
        E2eeSession bobSession = new E2eeSession("bob");
        InetAddress loopback = InetAddress.getLoopbackAddress();

        try (P2PPeerTransport alice = new P2PPeerTransport(aliceSession, loopback, 0);
             P2PPeerTransport bob = new P2PPeerTransport(bobSession, loopback, 0)) {

            CompletableFuture<P2PPeerTransport.PeerInfo> bobConnected = new CompletableFuture<>();
            CompletableFuture<E2eeSession.TextMessage> bobReceivedText = new CompletableFuture<>();
            CompletableFuture<E2eeSession.TextMessage> aliceReceivedReply = new CompletableFuture<>();

            bob.addListener(new P2PPeerTransport.Listener() {
                @Override
                public void onPeerConnected(P2PPeerTransport.PeerInfo peer) {
                    bobConnected.complete(peer);
                }

                @Override
                public void onEnvelope(
                        P2PPeerTransport.PeerInfo peer,
                        Envelope envelope,
                        byte[] rawPayload,
                        E2eeSession.IncomingResult result) {
                    if (result instanceof E2eeSession.TextMessage txt) {
                        bobReceivedText.complete(txt);
                    }
                }
            });

            alice.addListener(new P2PPeerTransport.Listener() {
                @Override
                public void onEnvelope(
                        P2PPeerTransport.PeerInfo peer,
                        Envelope envelope,
                        byte[] rawPayload,
                        E2eeSession.IncomingResult result) {
                    if (result instanceof E2eeSession.TextMessage txt) {
                        aliceReceivedReply.complete(txt);
                    }
                }
            });

            int alicePort = alice.start();
            int bobPort = bob.start();
            TestRunner.assertTrue(alicePort > 0 && bobPort > 0, "Ephemeral P2P TCP ports bound");

            P2PPeerTransport.PeerInfo alicePeerView =
                    alice.connectToPeer("127.0.0.1", bobPort).get(5, TimeUnit.SECONDS);
            P2PPeerTransport.PeerInfo bobPeerView = bobConnected.get(5, TimeUnit.SECONDS);

            TestRunner.assertEquals("bob", alicePeerView.userId(), "Alice sees bob");
            TestRunner.assertEquals("alice", bobPeerView.userId(), "Bob sees alice");
            TestRunner.assertEquals("p2p:alice:bob", alicePeerView.p2pRoomId(), "Canonical P2P room ID");
            TestRunner.assertEquals(alicePeerView.p2pRoomId(), bobPeerView.p2pRoomId(), "Matching P2P room ID");

            // Verify pinned keys and matching safety fingerprints on both sides.
            Fingerprint aliceFp = aliceSession.getPeerFingerprint("bob");
            Fingerprint bobFp = bobSession.getPeerFingerprint("alice");
            TestRunner.assertNotNull(aliceFp, "Alice pinned bob");
            TestRunner.assertNotNull(bobFp, "Bob pinned alice");
            TestRunner.assertEquals(aliceFp.hex(), bobFp.hex(), "Fingerprints match over direct P2P");

            // Send encrypted text from Alice -> Bob directly over TCP without any central server.
            String p2pRoom = alicePeerView.p2pRoomId();
            Envelope msgEnv = aliceSession.encryptText(p2pRoom, "Hello direct LAN!", List.of("alice", "bob"));
            alice.sendEnvelopeToPeer("bob", msgEnv);

            E2eeSession.TextMessage receivedByBob = bobReceivedText.get(5, TimeUnit.SECONDS);
            TestRunner.assertEquals("alice", receivedByBob.from(), "Bob sees sender alice");
            TestRunner.assertEquals(p2pRoom, receivedByBob.roomId(), "Room matches");
            TestRunner.assertEquals("Hello direct LAN!", receivedByBob.text(), "Decrypted plaintext matches");

            // Reply from Bob -> Alice.
            Envelope replyEnv = bobSession.encryptText(p2pRoom, "Copy that over P2P!", List.of("alice", "bob"));
            bob.sendEnvelopeToPeer("alice", replyEnv);

            E2eeSession.TextMessage receivedByAlice = aliceReceivedReply.get(5, TimeUnit.SECONDS);
            TestRunner.assertEquals("bob", receivedByAlice.from(), "Alice sees sender bob");
            TestRunner.assertEquals("Copy that over P2P!", receivedByAlice.text(), "Reply plaintext matches");
        }
    }

    private static void testP2pKeyChangeAndSpoofRejection() throws Exception {
        E2eeSession aliceSession = new E2eeSession("alice");
        E2eeSession realBob = new E2eeSession("bob");
        E2eeSession impostorBob = new E2eeSession("bob");
        InetAddress loopback = InetAddress.getLoopbackAddress();

        try (P2PPeerTransport alice = new P2PPeerTransport(aliceSession, loopback, 0);
             P2PPeerTransport realBobTransport = new P2PPeerTransport(realBob, loopback, 0);
             P2PPeerTransport impostorTransport = new P2PPeerTransport(impostorBob, loopback, 0)) {

            int bobPort = realBobTransport.start();
            int impostorPort = impostorTransport.start();
            alice.start();

            alice.connectToPeer("127.0.0.1", bobPort).get(5, TimeUnit.SECONDS);
            TestRunner.assertFalse(aliceSession.isPeerBlocked("bob"), "Real bob pinned without block");
            alice.disconnectPeer("bob");

            CompletableFuture<E2eeSession.KeyChanged> keyChangedFuture = new CompletableFuture<>();
            alice.addListener(new P2PPeerTransport.Listener() {
                @Override
                public void onEnvelope(
                        P2PPeerTransport.PeerInfo peer,
                        Envelope envelope,
                        byte[] rawPayload,
                        E2eeSession.IncomingResult result) {
                    if (result instanceof E2eeSession.KeyChanged kc) {
                        keyChangedFuture.complete(kc);
                    }
                }
            });

            CompletableFuture<P2PPeerTransport.PeerInfo> impostorConnect =
                    alice.connectToPeer("127.0.0.1", impostorPort);

            E2eeSession.KeyChanged kc = keyChangedFuture.get(5, TimeUnit.SECONDS);
            TestRunner.assertEquals("bob", kc.event().userId(), "Key change detected for bob");
            TestRunner.assertTrue(aliceSession.isPeerBlocked("bob"), "Impostor blocked on key change");
            TestRunner.assertThrows(Exception.class, () -> impostorConnect.get(5, TimeUnit.SECONDS),
                    "Handshake future fails on key change");
        }
    }

    private static void testLanDiscoveryLifecycle() throws Exception {
        KeyPair rsaA = Rsa.generateKeyPair();
        KeyPair ecA = Signing.generateKeyPair();
        KeyPair rsaB = Rsa.generateKeyPair();
        KeyPair ecB = Signing.generateKeyPair();
        int testMulticastPort = 45679;
        long now = System.currentTimeMillis();

        try (LanDiscovery discA = new LanDiscovery(
                     LanDiscovery.DEFAULT_GROUP, testMulticastPort,
                     "alice", "alice", rsaA, ecA, 50001, () -> now);
             LanDiscovery discB = new LanDiscovery(
                     LanDiscovery.DEFAULT_GROUP, testMulticastPort,
                     "bob", "bob", rsaB, ecB, 50002, () -> now)) {

            // Deterministic ingestion: self announcements ignored, valid peer announcement stored,
            // tampered packet rejected, stale peer pruned after PEER_TTL_MS.
            byte[] selfPkt = LanDiscovery.encodeSignedAnnouncement(
                    "bob", "bob", 50002, rsaB.getPublic(), ecB.getPublic(), ecB.getPrivate(), now);
            TestRunner.assertFalse(discB.processIncomingPacket(selfPkt, selfPkt.length, "127.0.0.1", now),
                    "Self announcement must be ignored");

            byte[] alicePkt = LanDiscovery.encodeSignedAnnouncement(
                    "alice", "alice", 50001, rsaA.getPublic(), ecA.getPublic(), ecA.getPrivate(), now);
            TestRunner.assertTrue(discB.processIncomingPacket(alicePkt, alicePkt.length, "192.168.1.42", now),
                    "Valid peer announcement must be ingested");
            TestRunner.assertEquals(1, discB.getDiscoveredPeers().size(), "One peer listed");
            LanDiscovery.DiscoveredPeer listed = discB.getDiscoveredPeers().get(0);
            TestRunner.assertEquals("alice", listed.userId(), "Discovered userId matches");
            TestRunner.assertEquals("192.168.1.42", listed.host(), "Discovered host matches");
            TestRunner.assertEquals(50001, listed.tcpPort(), "Discovered TCP port matches");

            byte[] tampered = alicePkt.clone();
            tampered[tampered.length - 1] ^= 0x0F;
            TestRunner.assertFalse(discB.processIncomingPacket(tampered, tampered.length, "192.168.1.42", now),
                    "Tampered packet must not be ingested");

            TestRunner.assertTrue(
                    discB.pruneStalePeers(now + LanDiscovery.PEER_TTL_MS + 1L),
                    "Stale peer pruned past TTL");
            TestRunner.assertEquals(0, discB.getDiscoveredPeers().size(), "Peer list empty after prune");

            // Real MulticastSocket bind/broadcast/close lifecycle must not throw even if multicast
            // traffic is filtered by a restricted network/sandbox.
            discA.start();
            discB.start();
            discA.announceNow();
            TestRunner.assertFalse(LanDiscovery.getLocalLanAddresses().isEmpty(),
                    "Local LAN/loopback address list must never be empty");
        }
    }
}
