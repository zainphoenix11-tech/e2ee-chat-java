package com.e2ee.crypto;

import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * In-memory trust store of pinned peer public keys (RSA-OAEP + ECDSA P-256).
 *
 * <p>Security invariant: once a peer's keys are pinned, a subsequent {@code hello} with different
 * keys NEVER silently overwrites the pinned keys; instead, a {@link KeyChangeEvent} is recorded for
 * Phase J3 MITM alerting and manual user verification.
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

    public record KeyChangeEvent(
            String userId,
            String displayName,
            byte[] expectedRsaSpki,
            byte[] expectedEcdsaSpki,
            byte[] receivedRsaSpki,
            byte[] receivedEcdsaSpki,
            long timestampMs) {

        public KeyChangeEvent {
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

    public enum HelloOutcome {
        PINNED_NEW,
        MATCHED_EXISTING,
        KEY_CHANGED
    }

    public record HelloResult(HelloOutcome outcome, PeerKeys pinnedKeys, KeyChangeEvent keyChangeEvent) {
    }

    private final Map<String, PeerKeys> pinnedPeers = new LinkedHashMap<>();
    private final List<KeyChangeEvent> keyChangeEvents = new ArrayList<>();

    /**
     * Records a verified {@code hello} announcement for {@code userId}.
     * Pins new peers on first sight; keeps existing keys intact and records a {@link KeyChangeEvent}
     * if a pinned peer announces different keys.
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

        KeyChangeEvent event = new KeyChangeEvent(
                userId,
                displayName != null && !displayName.isBlank() ? displayName : existing.displayName(),
                existing.rsaSpki(),
                existing.ecdsaSpki(),
                rsaSpki,
                ecdsaSpki,
                timestampMs);
        keyChangeEvents.add(event);
        return new HelloResult(HelloOutcome.KEY_CHANGED, existing, event);
    }

    public synchronized PeerKeys getPeer(String userId) {
        return pinnedPeers.get(userId);
    }

    public synchronized boolean contains(String userId) {
        return pinnedPeers.containsKey(userId);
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
