package com.e2ee.client;

import com.e2ee.common.Envelope;
import com.e2ee.crypto.EnvelopeCrypto;
import com.e2ee.crypto.Keybook;
import com.e2ee.crypto.ReplayCache;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Per-client E2EE session state coordinating identity keys, pinned peer {@link Keybook},
 * {@link ReplayCache}, signed {@code hello} handshakes, and hybrid envelope open/encrypt.
 */
public final class E2eeSession {

    public sealed interface IncomingResult
            permits PeerPinned, PeerAlreadyPinned, KeyChanged, TextMessage, Dropped, Ignored {
    }

    public record PeerPinned(String roomId, String userId, String displayName, boolean shouldReplyHello)
            implements IncomingResult {
    }

    public record PeerAlreadyPinned(String roomId, String userId, String displayName, boolean shouldReplyHello)
            implements IncomingResult {
    }

    public record KeyChanged(String roomId, Keybook.KeyChangeEvent event) implements IncomingResult {
    }

    public record TextMessage(String roomId, String from, String text, long ts, long expiresAt)
            implements IncomingResult {
    }

    public record Dropped(String roomId, String from, String reason) implements IncomingResult {
    }

    public record Ignored(String roomId) implements IncomingResult {
    }

    private final String userId;
    private final String displayName;
    private final KeyPair rsaKeyPair;
    private final KeyPair ecdsaKeyPair;
    private final Keybook keybook = new Keybook();
    private final ReplayCache replayCache = new ReplayCache();
    private final Set<String> answeredHellos = ConcurrentHashMap.newKeySet();

    public E2eeSession(String userId) {
        this(userId, userId, Rsa.generateKeyPair(), Signing.generateKeyPair());
    }

    public E2eeSession(String userId, String displayName, KeyPair rsaKeyPair, KeyPair ecdsaKeyPair) {
        if (!Envelope.isValidIdentifier(userId)) {
            throw new IllegalArgumentException("Invalid userId");
        }
        if (rsaKeyPair == null || ecdsaKeyPair == null) {
            throw new IllegalArgumentException("Key pairs must not be null");
        }
        this.userId = userId;
        this.displayName = (displayName == null || displayName.isBlank()) ? userId : displayName.trim();
        this.rsaKeyPair = rsaKeyPair;
        this.ecdsaKeyPair = ecdsaKeyPair;
    }

    public String getUserId() {
        return userId;
    }

    public String getDisplayName() {
        return displayName;
    }

    public KeyPair getRsaKeyPair() {
        return rsaKeyPair;
    }

    public KeyPair getEcdsaKeyPair() {
        return ecdsaKeyPair;
    }

    public Keybook getKeybook() {
        return keybook;
    }

    public ReplayCache getReplayCache() {
        return replayCache;
    }

    public Envelope createHello(String roomId) throws GeneralSecurityException {
        return EnvelopeCrypto.buildHello(
                roomId,
                userId,
                displayName,
                rsaKeyPair.getPublic(),
                ecdsaKeyPair.getPublic(),
                ecdsaKeyPair.getPrivate(),
                System.currentTimeMillis());
    }

    /**
     * Resolves pinned RSA public keys for {@code memberIds}, excluding this client.
     */
    public Map<String, PublicKey> resolveRecipientKeys(Collection<String> memberIds) {
        Map<String, PublicKey> keys = new LinkedHashMap<>();
        if (memberIds == null) {
            return keys;
        }
        for (String memberId : memberIds) {
            if (memberId == null || memberId.equals(userId)) {
                continue;
            }
            Keybook.PeerKeys peer = keybook.getPeer(memberId);
            if (peer != null) {
                keys.put(memberId, peer.rsaPublicKey());
            }
        }
        return keys;
    }

    public Envelope encryptText(String roomId, String text, Collection<String> memberIds)
            throws GeneralSecurityException {
        Map<String, PublicKey> recipients = resolveRecipientKeys(memberIds);
        return EnvelopeCrypto.encryptTextForRecipients(
                text,
                roomId,
                userId,
                System.currentTimeMillis(),
                0L,
                recipients,
                ecdsaKeyPair.getPrivate());
    }

    public void clearRoomHelloState(String roomId) {
        if (roomId == null) {
            return;
        }
        String prefix = roomId + "\0";
        answeredHellos.removeIf(key -> key.startsWith(prefix));
    }

    /**
     * Verifies, checks replay protection, updates {@link Keybook}, and decrypts incoming envelopes.
     */
    public synchronized IncomingResult processIncoming(Envelope envelope) {
        if (envelope == null || envelope.getVersion() != Envelope.VERSION) {
            return new Dropped("", "", "invalid-envelope");
        }
        String roomId = envelope.getRoomId();
        String from = envelope.getFrom();

        if ("hello".equals(envelope.getType())) {
            return processHello(envelope);
        }

        Keybook.PeerKeys sender = keybook.getPeer(from);
        if (sender == null) {
            return new Dropped(roomId, from, "unknown-sender");
        }

        // Verify signature FIRST before replay check or decryption.
        if (!Signing.verifyEnvelope(envelope, sender.ecdsaPublicKey())) {
            return new Dropped(roomId, from, "invalid-signature");
        }
        if (!replayCache.markSeen(envelope.getSig())) {
            return new Dropped(roomId, from, "replay");
        }

        if ("text".equals(envelope.getType())) {
            try {
                String text = EnvelopeCrypto.openText(
                        envelope, userId, rsaKeyPair.getPrivate(), sender.ecdsaPublicKey());
                return new TextMessage(roomId, from, text, envelope.getTs(), envelope.getExpiresAt());
            } catch (GeneralSecurityException e) {
                return new Dropped(roomId, from, "decrypt-failed");
            }
        }

        return new Dropped(roomId, from, "unsupported-type");
    }

    private IncomingResult processHello(Envelope envelope) {
        String roomId = envelope.getRoomId();
        String from = envelope.getFrom();
        EnvelopeCrypto.VerifiedHello verified = EnvelopeCrypto.parseAndVerifyHello(envelope);
        if (verified == null) {
            return new Dropped(roomId, from, "invalid-hello");
        }
        if (!replayCache.markSeen(envelope.getSig())) {
            return new Dropped(roomId, from, "replay");
        }
        if (from.equals(userId)) {
            return new Ignored(roomId);
        }

        Keybook.HelloResult result = keybook.recordHello(
                from,
                verified.displayName(),
                verified.rsaPublicKey(),
                verified.ecdsaPublicKey(),
                verified.rsaSpki(),
                verified.ecdsaSpki(),
                envelope.getTs());

        String answerKey = roomId + "\0" + from;
        return switch (result.outcome()) {
            case PINNED_NEW -> new PeerPinned(
                    roomId, from, verified.displayName(), answeredHellos.add(answerKey));
            case MATCHED_EXISTING -> new PeerAlreadyPinned(
                    roomId, from, verified.displayName(), answeredHellos.add(answerKey));
            case KEY_CHANGED -> new KeyChanged(roomId, result.keyChangeEvent());
        };
    }
}
