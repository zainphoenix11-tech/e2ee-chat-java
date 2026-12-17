package com.e2ee.test;

import com.e2ee.client.E2eeSession;
import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.AuthCrypto;
import com.e2ee.client.store.ContactStore;
import com.e2ee.client.store.DecoyData;
import com.e2ee.client.store.LocalVault;
import com.e2ee.client.ui.ChatFrame;
import com.e2ee.common.Envelope;
import com.e2ee.crypto.GroupVault;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.ShamirSecretSharing;
import com.e2ee.crypto.Signing;

import javax.swing.SwingUtilities;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * Phase J7 tests: Shamir secret sharing over GF(2^521 - 1), Group Vault AES-GCM + Shamir
 * round trips &amp; tampering safety, single-recipient {@code key-share} envelopes, duress password
 * salted PBKDF2 hashing &amp; panic wipe, and zero-storage/zero-network decoy mode.
 */
public final class PhaseJ7Tests {

    private PhaseJ7Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J7: Shamir any K shares reconstruct, different subsets work, K-1 fail",
                PhaseJ7Tests::testShamirSubsetsAndThreshold);
        runner.run("J7: Shamir supports 64-byte secrets and leading zeros, enforces bounds",
                PhaseJ7Tests::testShamir64ByteSecretAndBounds);
        runner.run("J7: GroupVault encrypt/decrypt and safe failure on tampering or K-1 shares",
                PhaseJ7Tests::testGroupVaultTamperingAndInsufficientShares);
        runner.run("J7: key-share envelope wraps for ONE recipient only and rejects others",
                PhaseJ7Tests::testKeyShareEnvelopeSingleRecipient);
        runner.run("J7: duress salted PBKDF2 hash, dual derivation, and panic directory wipe",
                PhaseJ7Tests::testDuressHashAndPanicWipe);
        runner.run("J7: decoy mode holds realistic data in memory and writes nothing to disk",
                PhaseJ7Tests::testDecoyModeWritesNothing);
    }

    private static void testShamirSubsetsAndThreshold() {
        byte[] secret = new byte[] { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, (byte) 0xFF };
        List<String> shares = ShamirSecretSharing.split(secret, 5, 3);
        TestRunner.assertEquals(5, shares.size(), "Should produce N=5 shares");

        // All C(5,3) = 10 subsets of size 3 must recover the exact secret.
        int subsetsChecked = 0;
        for (int i = 0; i < 5; i++) {
            for (int j = i + 1; j < 5; j++) {
                for (int m = j + 1; m < 5; m++) {
                    byte[] recovered = ShamirSecretSharing.combine(
                            List.of(shares.get(i), shares.get(j), shares.get(m)));
                    TestRunner.assertArrayEquals(secret, recovered,
                            "Subset (" + i + "," + j + "," + m + ") must recover exact secret");
                    subsetsChecked++;
                }
            }
        }
        TestRunner.assertEquals(10, subsetsChecked, "All 10 subsets of size 3 checked");

        // 4 or 5 shares also reconstruct cleanly.
        TestRunner.assertArrayEquals(
                secret,
                ShamirSecretSharing.combine(shares.subList(1, 5)),
                "4 shares must also reconstruct secret");

        // K - 1 = 2 shares must NOT recover the secret.
        byte[] insufficient = ShamirSecretSharing.combine(shares.get(0), shares.get(4));
        TestRunner.assertFalse(
                Arrays.equals(secret, insufficient),
                "K-1 shares must not recover the secret");
    }

    private static void testShamir64ByteSecretAndBounds() {
        BigInteger expectedPrime = BigInteger.ONE.shiftLeft(521).subtract(BigInteger.ONE);
        TestRunner.assertEquals(expectedPrime, ShamirSecretSharing.PRIME, "Prime must be 2^521 - 1");

        byte[] secret64 = new byte[64];
        secret64[0] = 0x00;
        secret64[1] = 0x00;
        for (int i = 2; i < 63; i++) {
            secret64[i] = (byte) (i * 7);
        }
        secret64[63] = (byte) 0xFE;

        List<String> shares = ShamirSecretSharing.split(secret64, 6, 4);
        TestRunner.assertEquals(6, shares.size(), "N=6 shares produced");

        byte[] subsetA = ShamirSecretSharing.combine(
                List.of(shares.get(0), shares.get(2), shares.get(3), shares.get(5)));
        byte[] subsetB = ShamirSecretSharing.combine(
                List.of(shares.get(1), shares.get(2), shares.get(4), shares.get(5)));
        TestRunner.assertArrayEquals(secret64, subsetA, "Subset A recovers 64-byte secret");
        TestRunner.assertArrayEquals(secret64, subsetB, "Subset B recovers 64-byte secret");

        byte[] kMinusOne = ShamirSecretSharing.combine(
                List.of(shares.get(0), shares.get(1), shares.get(2)));
        TestRunner.assertFalse(Arrays.equals(secret64, kMinusOne), "3 of 4 shares must fail");

        // Parameter validation checks.
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> ShamirSecretSharing.split(new byte[0], 3, 2),
                "Empty secret rejected");
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> ShamirSecretSharing.split(new byte[65], 3, 2),
                "65-byte secret rejected");
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> ShamirSecretSharing.split(secret64, 3, 1),
                "k < 2 rejected");
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> ShamirSecretSharing.split(secret64, 2, 3),
                "n < k rejected");
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> ShamirSecretSharing.split(secret64, 7, 3),
                "n > 6 rejected");
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> ShamirSecretSharing.combine(List.of(shares.get(0), shares.get(0))),
                "Duplicate share index rejected");
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> ShamirSecretSharing.combine(List.of(shares.get(0))),
                "Single share rejected");
    }

    private static void testGroupVaultTamperingAndInsufficientShares() throws Exception {
        String secretText = "recovery-phrase: alpha bravo charlie delta echo foxtrot";
        GroupVault.CreatedVault vault = GroupVault.createVault(secretText, 4, 3);

        TestRunner.assertEquals(32, vault.vaultId().length(), "16-byte vaultId hex length");
        TestRunner.assertEquals(vault.vaultId(), GroupVault.extractVaultId(vault.vaultBlob()),
                "Extracted vaultId matches");

        // Any 3 of 4 shares unlock the vault.
        TestRunner.assertEquals(
                secretText,
                GroupVault.openVault(vault.vaultBlob(), List.of(
                        vault.shares().get(0), vault.shares().get(2), vault.shares().get(3))),
                "Any K=3 shares unlock vault");
        TestRunner.assertEquals(
                secretText,
                GroupVault.openVault(vault.vaultBlob(), List.of(
                        vault.shares().get(1), vault.shares().get(2), vault.shares().get(3))),
                "Different K=3 subset unlocks vault");

        // K - 1 = 2 shares fail safely with null.
        TestRunner.assertEquals(
                null,
                GroupVault.openVault(vault.vaultBlob(), List.of(
                        vault.shares().get(0), vault.shares().get(1))),
                "K-1 shares must return null safely");

        // Tampering with vaultBlob (IV, vaultId AAD, or ciphertext) fails safely.
        byte[] blobBytes = Base64.getDecoder().decode(vault.vaultBlob());
        byte[] flippedIv = blobBytes.clone();
        flippedIv[0] ^= 0x01;
        TestRunner.assertEquals(null,
                GroupVault.openVault(Base64.getEncoder().encodeToString(flippedIv),
                        vault.shares().subList(0, 3)),
                "Tampered IV must return null");

        byte[] flippedVaultId = blobBytes.clone();
        flippedVaultId[14] ^= 0x01;
        TestRunner.assertEquals(null,
                GroupVault.openVault(Base64.getEncoder().encodeToString(flippedVaultId),
                        vault.shares().subList(0, 3)),
                "Tampered vaultId AAD must return null");

        byte[] flippedCt = blobBytes.clone();
        flippedCt[flippedCt.length - 1] ^= 0x01;
        TestRunner.assertEquals(null,
                GroupVault.openVault(Base64.getEncoder().encodeToString(flippedCt),
                        vault.shares().subList(0, 3)),
                "Tampered ciphertext must return null");

        // Tampering with one share value fails safely.
        String s2 = vault.shares().get(1);
        char lastChar = s2.charAt(s2.length() - 1);
        String tamperedShare = s2.substring(0, s2.length() - 1) + (lastChar == '0' ? '1' : '0');
        TestRunner.assertEquals(null,
                GroupVault.openVault(vault.vaultBlob(), List.of(
                        vault.shares().get(0), tamperedShare, vault.shares().get(2))),
                "Tampered share must return null");

        // Malformed blob/shares fail safely.
        TestRunner.assertEquals(null, GroupVault.openVault("not-base64!!!", vault.shares().subList(0, 3)),
                "Invalid Base64 blob returns null");
        TestRunner.assertEquals(null, GroupVault.openVault(vault.vaultBlob(), List.of("bad-share", "1:aa")),
                "Invalid share format returns null");
    }

    private static void testKeyShareEnvelopeSingleRecipient() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");
        E2eeSession carol = new E2eeSession("carol");

        String room = "vault-room";
        alice.processIncoming(bob.createHello(room));
        alice.processIncoming(carol.createHello(room));
        bob.processIncoming(alice.createHello(room));
        carol.processIncoming(alice.createHello(room));

        GroupVault.CreatedVault vault = GroupVault.createVault("shared master secret", 3, 2);
        GroupVault.KeySharePayload bobPayload = new GroupVault.KeySharePayload(
                vault.vaultId(), 1, 2, 3, vault.shares().get(0));
        GroupVault.KeySharePayload carolPayload = new GroupVault.KeySharePayload(
                vault.vaultId(), 2, 2, 3, vault.shares().get(1));

        Envelope envForBob = alice.encryptKeyShare(room, "bob", bobPayload);
        TestRunner.assertEquals("key-share", envForBob.getType(), "Envelope type must be key-share");
        TestRunner.assertEquals(1, envForBob.getWrappedKeys().size(),
                "key-share envelope must wrap for ONE recipient only");
        TestRunner.assertTrue(envForBob.getWrappedKeys().containsKey("bob"),
                "Wrapped key must target bob only");
        TestRunner.assertFalse(envForBob.getWrappedKeys().containsKey("carol"),
                "Carol must not receive a wrapped key for Bob's share");

        // Carol cannot open Bob's key-share envelope.
        E2eeSession.IncomingResult carolOnBobShare = carol.processIncoming(envForBob);
        TestRunner.assertTrue(
                carolOnBobShare instanceof E2eeSession.Dropped d
                        && "not-addressed-to-self".equals(d.reason()),
                "Non-recipient must drop key-share wrapped for another user");

        // Bob opens his share, Carol opens hers, and together they unlock the vault.
        E2eeSession.IncomingResult bobRes = bob.processIncoming(envForBob);
        TestRunner.assertTrue(bobRes instanceof E2eeSession.KeyShareMessage,
                "Bob must decrypt his key-share envelope");
        Envelope envForCarol = alice.encryptKeyShare(room, "carol", carolPayload);
        E2eeSession.IncomingResult carolRes = carol.processIncoming(envForCarol);
        TestRunner.assertTrue(carolRes instanceof E2eeSession.KeyShareMessage,
                "Carol must decrypt her key-share envelope");

        String bobShare = ((E2eeSession.KeyShareMessage) bobRes).payload().share();
        String carolShare = ((E2eeSession.KeyShareMessage) carolRes).payload().share();
        TestRunner.assertEquals(
                "shared master secret",
                GroupVault.openVault(vault.vaultBlob(), List.of(bobShare, carolShare)),
                "Recipients' decrypted shares unlock the Group Vault");
    }

    private static void testDuressHashAndPanicWipe() throws Exception {
        Path tempRoot = Files.createTempDirectory("e2ee-j7-duress-");
        try {
            Path accountDir = tempRoot.resolve("alice");
            AccountStorage storage = new AccountStorage("alice", accountDir);
            KeyPair rsa = Rsa.generateKeyPair();
            KeyPair ecdsa = Signing.generateKeyPair();
            char[] normalPass = "normal-vault-password".toCharArray();
            char[] duressPass = "panic-duress-password".toCharArray();

            AccountStorage.UnlockedAccount unlocked = storage.initializeNew(normalPass, rsa, ecdsa);
            storage.saveRoomHistory(unlocked.vaultKey(), "general", List.of(
                    new AccountStorage.StoredMessage("alice", "sensitive chat", 1000L, true, 0L)));
            ContactStore contacts = new ContactStore("alice");
            contacts.addContact(
                    "bob",
                    Base64.getEncoder().encodeToString(Rsa.encodePublicKey(Rsa.generateKeyPair().getPublic())),
                    Base64.getEncoder().encodeToString(Signing.encodePublicKey(Signing.generateKeyPair().getPublic())),
                    1000L);
            storage.saveContacts(unlocked.vaultKey(), contacts.listContacts());

            // Wrong current password cannot configure duress password.
            TestRunner.assertThrows(LocalVault.WrongVaultPasswordException.class,
                    () -> storage.saveDuressPassword("wrong-pass".toCharArray(), duressPass),
                    "Wrong current password must fail duress setup");

            // Save duress password (stored only as salted PBKDF2 hash).
            storage.saveDuressPassword(normalPass, duressPass);
            Path duressFile = accountDir.resolve("duress.dat");
            TestRunner.assertTrue(Files.exists(duressFile), "duress.dat should be written");
            byte[] rawDuressFile = Files.readAllBytes(duressFile);
            String rawAsText = new String(rawDuressFile, StandardCharsets.UTF_8);
            TestRunner.assertFalse(rawAsText.contains("panic-duress-password"),
                    "Plaintext duress password must NEVER be stored on disk");

            LocalVault.DuressRecord record = storage.loadDuressRecord();
            TestRunner.assertNotNull(record, "Duress hash record should load cleanly");

            // Both derivations run: normal password -> duressMatch=false; duress -> duressMatch=true.
            AuthCrypto.LoginPasswordCheck normalCheck =
                    AuthCrypto.evaluateLoginPasswords(normalPass, "alice", record);
            TestRunner.assertFalse(normalCheck.duressMatch(), "Normal password must not trigger duress");
            TestRunner.assertNotNull(normalCheck.loginSecret(), "Normal login secret derived");

            AuthCrypto.LoginPasswordCheck duressCheck =
                    AuthCrypto.evaluateLoginPasswords(duressPass, "alice", record);
            TestRunner.assertTrue(duressCheck.duressMatch(), "Duress password must match");
            TestRunner.assertNotNull(duressCheck.loginSecret(), "Both derivations still run");

            // Panic wipe removes the entire account directory including duress.dat.
            storage.wipeAccountDirectory();
            TestRunner.assertFalse(Files.exists(accountDir), "Account directory must be deleted on wipe");
            TestRunner.assertFalse(storage.exists(), "Vault must no longer exist");
            TestRunner.assertEquals(null, storage.loadDuressRecord(),
                    "Duress record must be gone after wipe");

            // Subsequent check with null record still runs dummy PBKDF2 and returns false.
            AuthCrypto.LoginPasswordCheck postWipeCheck =
                    AuthCrypto.evaluateLoginPasswords(duressPass, "alice", storage.loadDuressRecord());
            TestRunner.assertFalse(postWipeCheck.duressMatch(),
                    "After wipe, former duress password must no longer match locally");
        } finally {
            deleteRecursively(tempRoot);
        }
    }

    private static void testDecoyModeWritesNothing() throws Exception {
        String uniqueUser = "j7_decoy_user_" + System.nanoTime();
        Path wouldBeDir = AccountStorage.defaultAccountDir(uniqueUser);
        TestRunner.assertFalse(Files.exists(wouldBeDir), "Test precondition: dir must not exist");

        DecoyData.DecoySession decoy = DecoyData.create(uniqueUser);
        TestRunner.assertTrue(decoy.contacts().size() >= 3, "Decoy session includes fake contacts");
        TestRunner.assertFalse(decoy.roomHistories().isEmpty(), "Decoy session includes fake history");
        TestRunner.assertTrue(
                decoy.roomHistories().containsKey(decoy.initialRoomId()),
                "Initial decoy room has conversation history");
        TestRunner.assertFalse(Files.exists(wouldBeDir),
                "Creating DecoyData must write nothing to disk");

        // Verify ChatFrame opens in decoy mode cleanly without creating any directory or files.
        List<Throwable> edtErrors = new ArrayList<>();
        SwingUtilities.invokeAndWait(() -> {
            ChatFrame frame = null;
            try {
                frame = new ChatFrame(decoy);
                TestRunner.assertFalse(Files.exists(wouldBeDir),
                        "Decoy ChatFrame must write nothing to disk");
            } catch (Throwable t) {
                edtErrors.add(t);
            } finally {
                if (frame != null) {
                    frame.dispose();
                }
            }
        });
        if (!edtErrors.isEmpty()) {
            throw new AssertionError("Decoy ChatFrame failed", edtErrors.get(0));
        }
        TestRunner.assertFalse(Files.exists(wouldBeDir),
                "Decoy mode must leave zero files or directories on disk after dispose");
    }

    private static void deleteRecursively(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        } catch (Exception ignored) {
            // Best-effort cleanup.
        }
    }
}
