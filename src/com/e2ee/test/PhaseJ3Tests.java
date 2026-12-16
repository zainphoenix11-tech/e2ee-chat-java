package com.e2ee.test;

import com.e2ee.client.E2eeSession;
import com.e2ee.common.Envelope;
import com.e2ee.crypto.EnvelopeCrypto;
import com.e2ee.crypto.Fingerprint;
import com.e2ee.crypto.Keybook;
import com.e2ee.crypto.Rsa;

import java.awt.Color;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Phase J3 tests: symmetric safety fingerprints (4x4 hex, 6 colors, 6 words), key-change blocking,
 * exclusion from outgoing encryption, dropping incoming envelopes from blocked peers, accept/keep
 * resolution, and verified status reset when the fingerprint changes.
 */
public final class PhaseJ3Tests {

    private PhaseJ3Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J3: identical fingerprint on both sides with 4x4 hex, 6 colors, 6 words",
                PhaseJ3Tests::testFingerprintSymmetryAndFormat);
        runner.run("J3: fingerprint changes when either peer's key changes",
                PhaseJ3Tests::testFingerprintChangesWhenKeyChanges);
        runner.run("J3: blocked peers excluded from encryption and ignored on receive",
                PhaseJ3Tests::testBlockedPeersExcludedAndIgnored);
        runner.run("J3: accept new key restores messaging and resets verified status",
                PhaseJ3Tests::testAcceptRestoresMessagingAndResetsVerified);
        runner.run("J3: keep old key unblocks peer and preserves verified status",
                PhaseJ3Tests::testKeepOldKeyPreservesTrust);
    }

    private static void testFingerprintSymmetryAndFormat() throws Exception {
        TestRunner.assertEquals(64L, Fingerprint.WORD_LIST.size(), "Word list must have 64 entries");
        TestRunner.assertEquals(64L, new HashSet<>(Fingerprint.WORD_LIST).size(), "Words must be unique");
        TestRunner.assertEquals(16L, Fingerprint.COLOR_PALETTE.size(), "Color palette must have 16 entries");
        TestRunner.assertEquals(16L, new HashSet<>(Fingerprint.COLOR_PALETTE).size(), "Colors must be unique");

        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");

        alice.processIncoming(bob.createHello("room1"));
        bob.processIncoming(alice.createHello("room1"));

        Fingerprint aliceFp = alice.getPeerFingerprint("bob");
        Fingerprint bobFp = bob.getPeerFingerprint("alice");
        TestRunner.assertNotNull(aliceFp, "Alice fingerprint for Bob");
        TestRunner.assertNotNull(bobFp, "Bob fingerprint for Alice");

        TestRunner.assertEquals(aliceFp.hex(), bobFp.hex(), "Fingerprints must match on both sides");
        TestRunner.assertEquals(aliceFp, bobFp, "Fingerprint equals() must match");
        TestRunner.assertEquals(16L, aliceFp.hex().length(), "Hex must be 16 chars");
        TestRunner.assertEquals(4L, aliceFp.groups().size(), "4 hex groups");
        for (String group : aliceFp.groups()) {
            TestRunner.assertEquals(4L, group.length(), "Each group must be 4 chars");
            TestRunner.assertTrue(group.matches("[0-9A-F]{4}"), "Group must be uppercase hex: " + group);
        }
        TestRunner.assertEquals(6L, aliceFp.colors().size(), "6 color blocks");
        for (Color color : aliceFp.colors()) {
            TestRunner.assertTrue(Fingerprint.COLOR_PALETTE.contains(color), "Color from fixed palette");
        }
        TestRunner.assertEquals(6L, aliceFp.words().size(), "6 words");
        for (String word : aliceFp.words()) {
            TestRunner.assertTrue(Fingerprint.WORD_LIST.contains(word), "Word from 64-word list: " + word);
        }
        TestRunner.assertEquals(bobFp.formattedWords(), aliceFp.formattedWords(), "Words match on both sides");
    }

    private static void testFingerprintChangesWhenKeyChanges() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob1 = new E2eeSession("bob");
        E2eeSession bob2 = new E2eeSession("bob");

        alice.processIncoming(bob1.createHello("room1"));
        Fingerprint fp1 = alice.getPeerFingerprint("bob");

        E2eeSession.IncomingResult res = alice.processIncoming(bob2.createHello("room1"));
        TestRunner.assertTrue(res instanceof E2eeSession.KeyChanged, "Key change event emitted");

        Fingerprint pendingNewFp = alice.getPendingNewFingerprint("bob");
        TestRunner.assertNotNull(pendingNewFp, "Pending new fingerprint computed");
        TestRunner.assertFalse(fp1.hex().equals(pendingNewFp.hex()),
                "Fingerprint must change when Bob's keys change");

        // Also check direct computation when Alice's keys change.
        E2eeSession alice2 = new E2eeSession("alice");
        alice2.processIncoming(bob1.createHello("room1"));
        Fingerprint fpAliceChanged = alice2.getPeerFingerprint("bob");
        TestRunner.assertFalse(fp1.hex().equals(fpAliceChanged.hex()),
                "Fingerprint must change when Alice's keys change");
    }

    private static void testBlockedPeersExcludedAndIgnored() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob1 = new E2eeSession("bob");
        E2eeSession bob2 = new E2eeSession("bob");
        E2eeSession carol = new E2eeSession("carol");

        alice.processIncoming(bob1.createHello("group1"));
        alice.processIncoming(carol.createHello("group1"));
        bob1.processIncoming(alice.createHello("group1"));
        carol.processIncoming(alice.createHello("group1"));

        // Bob announces a new key pair -> Bob becomes BLOCKED on Alice.
        E2eeSession.IncomingResult change = alice.processIncoming(bob2.createHello("group1"));
        TestRunner.assertTrue(change instanceof E2eeSession.KeyChanged, "Key change recorded");
        TestRunner.assertTrue(alice.isPeerBlocked("bob"), "Bob must be blocked after key change");
        TestRunner.assertFalse(alice.isPeerBlocked("carol"), "Carol must remain unblocked");

        // Outgoing encryption must exclude blocked Bob and still wrap for Carol.
        Envelope groupMsg = alice.encryptText("group1", "only for unblocked", List.of("alice", "bob", "carol"));
        TestRunner.assertFalse(groupMsg.getWrappedKeys().containsKey("bob"),
                "Blocked peer Bob must have NO wrapped key");
        TestRunner.assertTrue(groupMsg.getWrappedKeys().containsKey("carol"),
                "Unblocked peer Carol must have a wrapped key");

        E2eeSession.IncomingResult carolRes = carol.processIncoming(groupMsg);
        TestRunner.assertTrue(
                carolRes instanceof E2eeSession.TextMessage t && "only for unblocked".equals(t.text()),
                "Carol decrypts message normally");

        // Incoming message signed with Bob's OLD (valid) key must still be dropped while blocked.
        Envelope fromBobOld = bob1.encryptText("group1", "msg with old key", Set.of("alice"));
        E2eeSession.IncomingResult droppedOld = alice.processIncoming(fromBobOld);
        TestRunner.assertTrue(
                droppedOld instanceof E2eeSession.Dropped d && "peer-blocked".equals(d.reason()),
                "Message from blocked peer (even with valid old sig) must be dropped");

        // Incoming message signed with Bob's NEW unaccepted key is also dropped.
        Envelope fromBobNew = EnvelopeCrypto.encryptTextForRecipients(
                "msg with new key",
                "group1",
                "bob",
                System.currentTimeMillis(),
                0L,
                Map.of("alice", alice.getRsaKeyPair().getPublic()),
                bob2.getEcdsaKeyPair().getPrivate());
        E2eeSession.IncomingResult droppedNew = alice.processIncoming(fromBobNew);
        TestRunner.assertTrue(droppedNew instanceof E2eeSession.Dropped,
                "Message from blocked peer with new key must be dropped");

        // Re-sending old hello does NOT silently unblock Bob.
        E2eeSession.IncomingResult oldHelloAgain = alice.processIncoming(bob1.createHello("group1"));
        TestRunner.assertTrue(
                oldHelloAgain instanceof E2eeSession.Dropped d && "peer-blocked".equals(d.reason()),
                "Matching hello while blocked must stay dropped/blocked");
        TestRunner.assertTrue(alice.isPeerBlocked("bob"), "Bob remains blocked until explicit decision");
    }

    private static void testAcceptRestoresMessagingAndResetsVerified() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob1 = new E2eeSession("bob");
        E2eeSession bob2 = new E2eeSession("bob");

        alice.processIncoming(bob1.createHello("room1"));
        bob1.processIncoming(alice.createHello("room1"));

        // Alice verifies Bob1.
        TestRunner.assertTrue(alice.markPeerVerified("bob"), "Mark bob1 verified");
        TestRunner.assertTrue(alice.isPeerVerified("bob"), "Bob1 is verified");
        Fingerprint oldFp = alice.getPeerFingerprint("bob");

        // Bob rotates to bob2 -> Bob becomes blocked and verification cannot be active.
        alice.processIncoming(bob2.createHello("room1"));
        TestRunner.assertTrue(alice.isPeerBlocked("bob"), "Bob is blocked");
        TestRunner.assertFalse(alice.isPeerVerified("bob"), "Blocked peer is not verified");

        // Cannot mark a blocked peer verified until key change is resolved.
        TestRunner.assertFalse(alice.markPeerVerified("bob"), "Cannot mark blocked peer verified");

        // Alice accepts the new key.
        TestRunner.assertTrue(alice.acceptKeyChange("bob"), "acceptKeyChange succeeds");
        TestRunner.assertFalse(alice.isPeerBlocked("bob"), "Bob unblocked after accept");
        TestRunner.assertFalse(alice.isPeerVerified("bob"),
                "Verified status MUST reset when fingerprint changes");

        // Pinned keys updated to bob2.
        Keybook.PeerKeys updated = alice.getKeybook().getPeer("bob");
        TestRunner.assertArrayEquals(
                Rsa.encodePublicKey(bob2.getRsaKeyPair().getPublic()),
                updated.rsaSpki(),
                "Pinned RSA key updated to bob2");

        // New fingerprint differs from old fingerprint and matches bob2's view.
        bob2.processIncoming(alice.createHello("room1"));
        Fingerprint newFp = alice.getPeerFingerprint("bob");
        TestRunner.assertFalse(oldFp.hex().equals(newFp.hex()), "Fingerprint changed after accept");
        TestRunner.assertEquals(bob2.getPeerFingerprint("alice"), newFp, "New fingerprint matches bob2");

        // Messaging is restored in both directions with bob2.
        Envelope aliceToBob2 = alice.encryptText("room1", "welcome back bob2", Set.of("bob"));
        E2eeSession.IncomingResult bob2Got = bob2.processIncoming(aliceToBob2);
        TestRunner.assertTrue(
                bob2Got instanceof E2eeSession.TextMessage t && "welcome back bob2".equals(t.text()),
                "Bob2 decrypts Alice's message after accept");

        Envelope bob2ToAlice = bob2.encryptText("room1", "thanks alice", Set.of("alice"));
        E2eeSession.IncomingResult aliceGot = alice.processIncoming(bob2ToAlice);
        TestRunner.assertTrue(
                aliceGot instanceof E2eeSession.TextMessage t && "thanks alice".equals(t.text()),
                "Alice decrypts Bob2's message after accept");
    }

    private static void testKeepOldKeyPreservesTrust() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob1 = new E2eeSession("bob");
        E2eeSession attacker = new E2eeSession("bob");

        alice.processIncoming(bob1.createHello("room1"));
        bob1.processIncoming(alice.createHello("room1"));
        TestRunner.assertTrue(alice.markPeerVerified("bob"), "Verify original bob1");

        // Attacker sends key change -> Bob blocked.
        alice.processIncoming(attacker.createHello("room1"));
        TestRunner.assertTrue(alice.isPeerBlocked("bob"), "Bob blocked on key change");

        // Alice chooses "Keep old key".
        TestRunner.assertTrue(alice.keepOldKey("bob"), "keepOldKey succeeds");
        TestRunner.assertFalse(alice.isPeerBlocked("bob"), "Bob unblocked");
        TestRunner.assertTrue(alice.isPeerVerified("bob"),
                "Verified status preserved when old key is kept");

        // Old bob1 messaging works; attacker still fails signature verification.
        Envelope validFromBob1 = bob1.encryptText("room1", "still real bob", Set.of("alice"));
        E2eeSession.IncomingResult ok = alice.processIncoming(validFromBob1);
        TestRunner.assertTrue(
                ok instanceof E2eeSession.TextMessage t && "still real bob".equals(t.text()),
                "Original bob1 messaging restored");

        Envelope forgedFromAttacker = EnvelopeCrypto.encryptTextForRecipients(
                "fake bob",
                "room1",
                "bob",
                System.currentTimeMillis(),
                0L,
                Map.of("alice", alice.getRsaKeyPair().getPublic()),
                attacker.getEcdsaKeyPair().getPrivate());
        E2eeSession.IncomingResult rejected = alice.processIncoming(forgedFromAttacker);
        TestRunner.assertTrue(
                rejected instanceof E2eeSession.Dropped d && "invalid-signature".equals(d.reason()),
                "Attacker key still rejected after keeping old key");
    }
}
