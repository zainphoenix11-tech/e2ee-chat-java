package com.e2ee.crypto;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * In-memory trust store of pinned peer public keys (RSA-OAEP + ECDSA P-256), verified
 * fingerprints, and key-change blocking state.
 *
 * <p>Security invariant: once a peer's keys are pinned, a subsequent {@code hello} with different
 * keys NEVER silently overwrites the pinned keys; instead, the peer is marked blocked and a
 * {@link KeyChangeEvent} + {@link PendingKeyChange} are recorded until the user explicitly accepts
 * the new key or keeps the old key.
 */
public final class Keybook {

    public record PeerKeys(
            String userId,
            String displayName,
            PublicKey rsaPublicKey,
            PublicKey ecdsaPublicKey,
            byte[] rsaSpki,
            byte[] ecdsaSpki) {

        public PeerKeys {
            rsaSpki = rsaSpki.clone();
            ecdsaSpki = ecdsaSpki.clone();
        }

        @Override
        public byte[] rsaSpki() {
            return rsaSpki.clone();
        }

        @Override
        public byte[] ecdsaSpki() {
            return ecdsaSpki.clone();
        }

        public boolean matchesKeys(byte[] otherRsaSpki, byte[] otherEcdsaSpki) {
            return otherRsaSpki != null
                    && otherEcdsaSpki != null
                    && MessageDigest.isEqual(this.rsaSpki, otherRsaSpki)
                    && MessageDigest.isEqual(this.ecdsaSpki, otherEcdsaSpki);
        }
    }

    public enum KeyChangeReason {
        KEY_CHANGED,
        DIRECTORY_MISMATCH
    }

    public record DirectoryKeys(byte[] rsaSpki, byte[] ecdsaSpki) {
        public DirectoryKeys {
            rsaSpki = rsaSpki.clone();
            ecdsaSpki = ecdsaSpki.clone();
        }

        @Override
        public byte[] rsaSpki() {
            return rsaSpki.clone();
        }

        @Override
        public byte[] ecdsaSpki() {
            return ecdsaSpki.clone();
        }

        public boolean matchesKeys(byte[] otherRsaSpki, byte[] otherEcdsaSpki) {
            return otherRsaSpki != null
                    && otherEcdsaSpki != null
                    && MessageDigest.isEqual(this.rsaSpki, otherRsaSpki)
                    && MessageDigest.isEqual(this.ecdsaSpki, otherEcdsaSpki);
        }
    }

    public record KeyChangeEvent(
            String userId,
            String displayName,
            KeyChangeReason reason,
            byte[] expectedRsaSpki,
            byte[] expectedEcdsaSpki,
            byte[] receivedRsaSpki,
            byte[] receivedEcdsaSpki,
            long timestampMs) {

        public KeyChangeEvent(
                String userId,
                String displayName,
                byte[] expectedRsaSpki,
                byte[] expectedEcdsaSpki,
                byte[] receivedRsaSpki,
                byte[] receivedEcdsaSpki,
                long timestampMs) {
            this(
                    userId,
                    displayName,
                    KeyChangeReason.KEY_CHANGED,
                    expectedRsaSpki,
                    expectedEcdsaSpki,
                    receivedRsaSpki,
                    receivedEcdsaSpki,
                    timestampMs);
        }

        public KeyChangeEvent {
            reason = reason == null ? KeyChangeReason.KEY_CHANGED : reason;
            expectedRsaSpki = expectedRsaSpki.clone();
            expectedEcdsaSpki = expectedEcdsaSpki.clone();
            receivedRsaSpki = receivedRsaSpki.clone();
            receivedEcdsaSpki = receivedEcdsaSpki.clone();
        }

        @Override
        public byte[] expectedRsaSpki() {
            return expectedRsaSpki.clone();
        }

        @Override
        public byte[] expectedEcdsaSpki() {
            return expectedEcdsaSpki.clone();
        }

        @Override
        public byte[] receivedRsaSpki() {
            return receivedRsaSpki.clone();
        }

        @Override
        public byte[] receivedEcdsaSpki() {
            return receivedEcdsaSpki.clone();
        }
    }

    public record PendingKeyChange(
            String userId,
            String displayName,
            KeyChangeReason reason,
            PublicKey newRsaPublicKey,
            PublicKey newEcdsaPublicKey,
            byte[] newRsaSpki,
            byte[] newEcdsaSpki,
            byte[] expectedRsaSpki,
            byte[] expectedEcdsaSpki,
            long timestampMs) {

        public PendingKeyChange(
                String userId,
                String displayName,
                PublicKey newRsaPublicKey,
                PublicKey newEcdsaPublicKey,
                byte[] newRsaSpki,
                byte[] newEcdsaSpki,
                byte[] expectedRsaSpki,
                byte[] expectedEcdsaSpki,
                long timestampMs) {
            this(
                    userId,
                    displayName,
                    KeyChangeReason.KEY_CHANGED,
                    newRsaPublicKey,
                    newEcdsaPublicKey,
                    newRsaSpki,
                    newEcdsaSpki,
                    expectedRsaSpki,
                    expectedEcdsaSpki,
                    timestampMs);
        }

        public PendingKeyChange {
            reason = reason == null ? KeyChangeReason.KEY_CHANGED : reason;
            newRsaSpki = newRsaSpki.clone();
            newEcdsaSpki = newEcdsaSpki.clone();
            expectedRsaSpki = expectedRsaSpki.clone();
            expectedEcdsaSpki = expectedEcdsaSpki.clone();
        }

        @Override
        public byte[] newRsaSpki() {
            return newRsaSpki.clone();
        }

        @Override
        public byte[] newEcdsaSpki() {
            return newEcdsaSpki.clone();
        }

        @Override
        public byte[] expectedRsaSpki() {
            return expectedRsaSpki.clone();
        }

        @Override
        public byte[] expectedEcdsaSpki() {
            return expectedEcdsaSpki.clone();
        }
    }

    public enum HelloOutcome {
        PINNED_NEW,
        MATCHED_EXISTING,
        KEY_CHANGED
    }

    public record HelloResult(HelloOutcome outcome, PeerKeys pinnedKeys, KeyChangeEvent keyChangeEvent) {
    }

    private final Map<String, PeerKeys> pinnedPeers = new LinkedHashMap<>();
    private final Map<String, DirectoryKeys> directoryKeysByPeer = new HashMap<>();
    private final List<KeyChangeEvent> keyChangeEvents = new ArrayList<>();
    private final Map<String, PendingKeyChange> pendingKeyChanges = new LinkedHashMap<>();
    private final Set<String> blockedPeers = new LinkedHashSet<>();
    private final Map<String, String> verifiedFingerprints = new HashMap<>();

    /**
     * Records server-directory keys for a contact purely for mismatch detection; these keys are
     * NOT pinned or trusted until a matching signed {@code hello} arrives from the peer.
     */
    public synchronized void setDirectoryKeys(String userId, byte[] rsaSpki, byte[] ecdsaSpki) {
        if (userId == null || userId.isBlank() || rsaSpki == null || ecdsaSpki == null) {
            return;
        }
        directoryKeysByPeer.put(
                userId.trim().toLowerCase(Locale.ROOT),
                new DirectoryKeys(rsaSpki, ecdsaSpki));
    }

    public synchronized void removeDirectoryKeys(String userId) {
        if (userId == null) {
            return;
        }
        directoryKeysByPeer.remove(userId.trim().toLowerCase(Locale.ROOT));
    }

    public synchronized DirectoryKeys getDirectoryKeys(String userId) {
        if (userId == null) {
            return null;
        }
        return directoryKeysByPeer.get(userId.trim().toLowerCase(Locale.ROOT));
    }

    /**
     * Records a verified {@code hello} announcement for {@code userId}.
     * Pins new peers on first sight; keeps existing keys intact, blocks the peer, and records a
     * {@link KeyChangeEvent} and {@link PendingKeyChange} if a pinned peer announces different keys.
     */
    public synchronized HelloResult recordHello(
            String userId,
            String displayName,
            PublicKey rsaPublicKey,
            PublicKey ecdsaPublicKey,
            byte[] rsaSpki,
            byte[] ecdsaSpki,
            long timestampMs) {
        if (userId == null || userId.isBlank()) {
            throw new IllegalArgumentException("userId must not be blank");
        }
        if (rsaPublicKey == null || ecdsaPublicKey == null || rsaSpki == null || ecdsaSpki == null) {
            throw new IllegalArgumentException("Public keys must not be null");
        }

        PeerKeys existing = pinnedPeers.get(userId);
        if (existing == null) {
            DirectoryKeys directoryKeys = directoryKeysByPeer.get(userId.trim().toLowerCase(Locale.ROOT));
            if (directoryKeys != null && !directoryKeys.matchesKeys(rsaSpki, ecdsaSpki)) {
                String effectiveName = displayName != null && !displayName.isBlank() ? displayName : userId;
                KeyChangeEvent event = new KeyChangeEvent(
                        userId,
                        effectiveName,
                        KeyChangeReason.DIRECTORY_MISMATCH,
                        directoryKeys.rsaSpki(),
                        directoryKeys.ecdsaSpki(),
                        rsaSpki,
                        ecdsaSpki,
                        timestampMs);
                keyChangeEvents.add(event);
                pendingKeyChanges.put(userId, new PendingKeyChange(
                        userId,
                        effectiveName,
                        KeyChangeReason.DIRECTORY_MISMATCH,
                        rsaPublicKey,
                        ecdsaPublicKey,
                        rsaSpki,
                        ecdsaSpki,
                        directoryKeys.rsaSpki(),
                        directoryKeys.ecdsaSpki(),
                        timestampMs));
                blockedPeers.add(userId);
                return new HelloResult(HelloOutcome.KEY_CHANGED, null, event);
            }

            PeerKeys created = new PeerKeys(
                    userId,
                    displayName != null && !displayName.isBlank() ? displayName : userId,
                    rsaPublicKey,
                    ecdsaPublicKey,
                    rsaSpki,
                    ecdsaSpki);
            pinnedPeers.put(userId, created);
            return new HelloResult(HelloOutcome.PINNED_NEW, created, null);
        }

        if (existing.matchesKeys(rsaSpki, ecdsaSpki)) {
            return new HelloResult(HelloOutcome.MATCHED_EXISTING, existing, null);
        }

        String effectiveName = displayName != null && !displayName.isBlank()
                ? displayName
                : existing.displayName();
        KeyChangeEvent event = new KeyChangeEvent(
                userId,
                effectiveName,
                KeyChangeReason.KEY_CHANGED,
                existing.rsaSpki(),
                existing.ecdsaSpki(),
                rsaSpki,
                ecdsaSpki,
                timestampMs);
        keyChangeEvents.add(event);
        pendingKeyChanges.put(userId, new PendingKeyChange(
                userId,
                effectiveName,
                KeyChangeReason.KEY_CHANGED,
                rsaPublicKey,
                ecdsaPublicKey,
                rsaSpki,
                ecdsaSpki,
                existing.rsaSpki(),
                existing.ecdsaSpki(),
                timestampMs));
        blockedPeers.add(userId);
        return new HelloResult(HelloOutcome.KEY_CHANGED, existing, event);
    }

    public synchronized PeerKeys getPeer(String userId) {
        return pinnedPeers.get(userId);
    }

    public synchronized boolean contains(String userId) {
        return pinnedPeers.containsKey(userId);
    }

    public synchronized boolean isBlocked(String userId) {
        return userId != null && blockedPeers.contains(userId);
    }

    public synchronized Set<String> getBlockedPeers() {
        return Set.copyOf(blockedPeers);
    }

    public synchronized PendingKeyChange getPendingKeyChange(String userId) {
        return pendingKeyChanges.get(userId);
    }

    public synchronized Map<String, PendingKeyChange> getPendingKeyChanges() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(pendingKeyChanges));
    }

    /**
     * Replaces the pinned keys for {@code userId} with the pending new keys, clears the block, and
     * resets any prior verified status because the safety fingerprint has changed.
     */
    public synchronized boolean acceptKeyChange(String userId) {
        PendingKeyChange pending = pendingKeyChanges.remove(userId);
        if (pending == null) {
            return false;
        }
        pinnedPeers.put(userId, new PeerKeys(
                userId,
                pending.displayName(),
                pending.newRsaPublicKey(),
                pending.newEcdsaPublicKey(),
                pending.newRsaSpki(),
                pending.newEcdsaSpki()));
        blockedPeers.remove(userId);
        verifiedFingerprints.remove(userId);
        return true;
    }

    /**
     * Rejects the pending new keys, keeps the originally trusted keys intact (pinning the expected
     * directory keys if an unpinned directory mismatch occurred), and unblocks {@code userId}.
     */
    public synchronized boolean keepOldKey(String userId) {
        PendingKeyChange removedPending = pendingKeyChanges.remove(userId);
        boolean removedBlock = blockedPeers.remove(userId);
        if (!pinnedPeers.containsKey(userId) && removedPending != null) {
            try {
                PublicKey expectedRsa = Rsa.decodePublicKey(removedPending.expectedRsaSpki());
                PublicKey expectedEcdsa = Signing.decodePublicKey(removedPending.expectedEcdsaSpki());
                pinnedPeers.put(userId, new PeerKeys(
                        userId,
                        removedPending.displayName(),
                        expectedRsa,
                        expectedEcdsa,
                        removedPending.expectedRsaSpki(),
                        removedPending.expectedEcdsaSpki()));
            } catch (GeneralSecurityException ignored) {
                // If expected directory bytes fail decoding, peer remains unpinned.
            }
        }
        return removedPending != null || removedBlock;
    }

    /**
     * Marks a pinned, unblocked peer as verified for the specified fingerprint hex string.
     */
    public synchronized boolean markVerified(String userId, String fingerprintHex) {
        if (userId == null || fingerprintHex == null || fingerprintHex.isBlank()) {
            return false;
        }
        if (!pinnedPeers.containsKey(userId) || blockedPeers.contains(userId)) {
            return false;
        }
        verifiedFingerprints.put(userId, fingerprintHex);
        return true;
    }

    public synchronized String getVerifiedFingerprintHex(String userId) {
        return verifiedFingerprints.get(userId);
    }

    /**
     * Returns {@code true} only if {@code userId} is pinned, unblocked, and its stored verified
     * fingerprint matches {@code currentFingerprintHex}.
     */
    public synchronized boolean isVerified(String userId, String currentFingerprintHex) {
        if (userId == null || currentFingerprintHex == null || currentFingerprintHex.isBlank()) {
            return false;
        }
        if (!pinnedPeers.containsKey(userId) || blockedPeers.contains(userId)) {
            return false;
        }
        return currentFingerprintHex.equals(verifiedFingerprints.get(userId));
    }

    public synchronized void clearVerification(String userId) {
        verifiedFingerprints.remove(userId);
    }

    public synchronized Map<String, String> exportVerifiedFingerprints() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(verifiedFingerprints));
    }

    public synchronized void restoreState(
            List<PeerKeys> peers, Map<String, String> verified) {
        pinnedPeers.clear();
        pendingKeyChanges.clear();
        blockedPeers.clear();
        verifiedFingerprints.clear();
        if (peers != null) {
            for (PeerKeys peer : peers) {
                if (peer != null && peer.userId() != null) {
                    pinnedPeers.put(peer.userId(), peer);
                }
            }
        }
        if (verified != null) {
            for (Map.Entry<String, String> entry : verified.entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null && !entry.getValue().isBlank()) {
                    verifiedFingerprints.put(entry.getKey(), entry.getValue());
                }
            }
        }
    }

    public synchronized Map<String, PeerKeys> snapshotPeers() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(pinnedPeers));
    }

    public synchronized List<KeyChangeEvent> getKeyChangeEvents() {
        return List.copyOf(keyChangeEvents);
    }

    public synchronized boolean hasKeyChanged(String userId) {
        for (KeyChangeEvent event : keyChangeEvents) {
            if (event.userId().equals(userId)) {
                return true;
            }
        }
        return false;
    }

    public synchronized int size() {
        return pinnedPeers.size();
    }
}
