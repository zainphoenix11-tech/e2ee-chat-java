package com.e2ee.client;

import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.ContactStore;
import com.e2ee.common.Envelope;
import com.e2ee.common.FileTransferProtocol;
import com.e2ee.crypto.Aes;
import com.e2ee.crypto.EnvelopeCrypto;
import com.e2ee.crypto.Fingerprint;
import com.e2ee.crypto.GroupVault;
import com.e2ee.crypto.Keybook;
import com.e2ee.crypto.ReplayCache;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Per-client E2EE session state coordinating identity keys, pinned peer {@link Keybook},
 * {@link ReplayCache}, signed {@code hello} handshakes, and hybrid envelope open/encrypt.
 */
public final class E2eeSession {

    public sealed interface IncomingResult
            permits PeerPinned, PeerAlreadyPinned, KeyChanged, TextMessage, KeyShareMessage,
                    FileChunkMessage, WhiteboardMessage, CodePadMessage, Dropped, Ignored {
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

    public record KeyShareMessage(
            String roomId, String from, GroupVault.KeySharePayload payload, long ts)
            implements IncomingResult {
    }

    public record FileChunkMessage(
            String roomId, String from, FileTransferProtocol.FileChunk chunk, long ts)
            implements IncomingResult {
    }

    public record WhiteboardMessage(
            String roomId, String from, WhiteboardCodec.Payload payload, long ts)
            implements IncomingResult {
    }

    public record CodePadMessage(
            String roomId, String from, CodePadCodec.CodePadState state, long ts)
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
    private final LongSupplier clock;

    public E2eeSession(String userId) {
        this(userId, userId, Rsa.generateKeyPair(), Signing.generateKeyPair(), System::currentTimeMillis);
    }

    public E2eeSession(AccountStorage.UnlockedAccount account) {
        this(
                account.username(),
                account.username(),
                account.rsaKeyPair(),
                account.ecdsaKeyPair(),
                System::currentTimeMillis);
        keybook.restoreState(account.pinnedPeers(), account.verifiedFingerprints());
        replayCache.restoreSignatures(account.replaySignatures());
        if (account.contacts() != null) {
            for (ContactStore.Contact contact : account.contacts()) {
                try {
                    setContactDirectoryKeys(
                            contact.username(), contact.rsaPublicKeyB64(), contact.ecdsaPublicKeyB64());
                } catch (IllegalArgumentException ignored) {
                    // Skip malformed contact key entry during restore.
                }
            }
        }
    }

    public E2eeSession(String userId, String displayName, KeyPair rsaKeyPair, KeyPair ecdsaKeyPair) {
        this(userId, displayName, rsaKeyPair, ecdsaKeyPair, System::currentTimeMillis);
    }

    public E2eeSession(
            String userId,
            String displayName,
            KeyPair rsaKeyPair,
            KeyPair ecdsaKeyPair,
            LongSupplier clock) {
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
        this.clock = clock == null ? System::currentTimeMillis : clock;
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
     * Resolves pinned, unblocked RSA public keys for {@code memberIds}, excluding this client and
     * any peer blocked due to an unresolved key change.
     */
    public Map<String, PublicKey> resolveRecipientKeys(Collection<String> memberIds) {
        Map<String, PublicKey> keys = new LinkedHashMap<>();
        if (memberIds == null) {
            return keys;
        }
        for (String memberId : memberIds) {
            if (memberId == null || memberId.equals(userId) || keybook.isBlocked(memberId)) {
                continue;
            }
            Keybook.PeerKeys peer = keybook.getPeer(memberId);
            if (peer != null) {
                keys.put(memberId, peer.rsaPublicKey());
            }
        }
        return keys;
    }

    public List<String> getBlockedPeersIn(Collection<String> memberIds) {
        List<String> blocked = new ArrayList<>();
        if (memberIds == null) {
            return blocked;
        }
        for (String memberId : memberIds) {
            if (memberId != null && !memberId.equals(userId) && keybook.isBlocked(memberId)) {
                blocked.add(memberId);
            }
        }
        return blocked;
    }

    public boolean isPeerBlocked(String peerId) {
        return keybook.isBlocked(peerId);
    }

    public void setContactDirectoryKeys(
            String username, String rsaPublicKeyB64, String ecdsaPublicKeyB64) {
        if (username == null || rsaPublicKeyB64 == null || ecdsaPublicKeyB64 == null) {
            return;
        }
        byte[] rsaSpki = Base64.getDecoder().decode(rsaPublicKeyB64);
        byte[] ecdsaSpki = Base64.getDecoder().decode(ecdsaPublicKeyB64);
        keybook.setDirectoryKeys(username, rsaSpki, ecdsaSpki);
    }

    public void removeContactDirectoryKeys(String username) {
        keybook.removeDirectoryKeys(username);
    }

    public Fingerprint getPeerFingerprint(String peerId) {
        Keybook.PeerKeys peer = keybook.getPeer(peerId);
        if (peer != null) {
            return Fingerprint.compute(rsaKeyPair, ecdsaKeyPair, peer);
        }
        Keybook.PendingKeyChange pending = keybook.getPendingKeyChange(peerId);
        if (pending != null) {
            return Fingerprint.compute(
                    rsaKeyPair.getPublic().getEncoded(),
                    ecdsaKeyPair.getPublic().getEncoded(),
                    pending.expectedRsaSpki(),
                    pending.expectedEcdsaSpki());
        }
        return null;
    }

    public Fingerprint getPendingNewFingerprint(String peerId) {
        Keybook.PendingKeyChange pending = keybook.getPendingKeyChange(peerId);
        if (pending == null) {
            return null;
        }
        return Fingerprint.compute(
                rsaKeyPair.getPublic().getEncoded(),
                ecdsaKeyPair.getPublic().getEncoded(),
                pending.newRsaSpki(),
                pending.newEcdsaSpki());
    }

    public boolean markPeerVerified(String peerId) {
        Fingerprint fp = getPeerFingerprint(peerId);
        if (fp == null) {
            return false;
        }
        return keybook.markVerified(peerId, fp.hex());
    }

    public boolean isPeerVerified(String peerId) {
        Fingerprint fp = getPeerFingerprint(peerId);
        if (fp == null) {
            return false;
        }
        return keybook.isVerified(peerId, fp.hex());
    }

    public boolean acceptKeyChange(String peerId) {
        boolean accepted = keybook.acceptKeyChange(peerId);
        if (accepted && peerId != null) {
            String suffix = "\0" + peerId;
            answeredHellos.removeIf(entry -> entry.endsWith(suffix));
        }
        return accepted;
    }

    public boolean keepOldKey(String peerId) {
        return keybook.keepOldKey(peerId);
    }

    public Envelope encryptText(String roomId, String text, Collection<String> memberIds)
            throws GeneralSecurityException {
        return encryptText(roomId, text, memberIds, 0L);
    }

    public Envelope encryptText(
            String roomId, String text, Collection<String> memberIds, long expiresAt)
            throws GeneralSecurityException {
        if (expiresAt < 0L) {
            throw new IllegalArgumentException("expiresAt must be non-negative");
        }
        Map<String, PublicKey> recipients = resolveRecipientKeys(memberIds);
        return EnvelopeCrypto.encryptTextForRecipients(
                text,
                roomId,
                userId,
                clock.getAsLong(),
                expiresAt,
                recipients,
                ecdsaKeyPair.getPrivate());
    }

    public Envelope encryptTextBytes(
            String roomId, byte[] utf8Bytes, Collection<String> memberIds, long expiresAt)
            throws GeneralSecurityException {
        if (expiresAt < 0L) {
            throw new IllegalArgumentException("expiresAt must be non-negative");
        }
        Map<String, PublicKey> recipients = resolveRecipientKeys(memberIds);
        return EnvelopeCrypto.encryptForRecipients(
                utf8Bytes,
                "text",
                roomId,
                userId,
                clock.getAsLong(),
                expiresAt,
                recipients,
                ecdsaKeyPair.getPrivate());
    }

    /**
     * Encrypts a single Shamir {@code key-share} envelope wrapped exclusively for ONE recipient.
     */
    public Envelope encryptKeyShare(
            String roomId, String recipientId, GroupVault.KeySharePayload payload)
            throws GeneralSecurityException {
        if (recipientId == null || recipientId.equals(userId)) {
            throw new IllegalArgumentException("Key share recipient must be a peer");
        }
        if (payload == null) {
            throw new IllegalArgumentException("Key share payload must not be null");
        }
        if (keybook.isBlocked(recipientId)) {
            throw new GeneralSecurityException("Recipient is blocked due to key change: " + recipientId);
        }
        Keybook.PeerKeys peer = keybook.getPeer(recipientId);
        if (peer == null) {
            throw new GeneralSecurityException("No pinned public key for recipient: " + recipientId);
        }
        byte[] encoded = payload.encode();
        try {
            return EnvelopeCrypto.encryptForRecipients(
                    encoded,
                    "key-share",
                    roomId,
                    userId,
                    clock.getAsLong(),
                    0L,
                    Map.of(recipientId, peer.rsaPublicKey()),
                    ecdsaKeyPair.getPrivate());
        } finally {
            Aes.zero(encoded);
        }
    }

    /**
     * Encrypts one {@code file-chunk} envelope in a direct chat ({@code dm:...}) wrapped for the
     * single direct-chat recipient.
     */
    public Envelope encryptFileChunk(
            String roomId, String recipientId, FileTransferProtocol.FileChunk chunk)
            throws GeneralSecurityException {
        if (roomId == null || (!roomId.startsWith("dm:") && !roomId.startsWith("p2p:"))) {
            throw new IllegalArgumentException("Encrypted file sharing is only allowed in direct chats");
        }
        if (recipientId == null || recipientId.equals(userId)) {
            throw new IllegalArgumentException("File recipient must be a peer");
        }
        if (chunk == null) {
            throw new IllegalArgumentException("File chunk must not be null");
        }
        if (keybook.isBlocked(recipientId)) {
            throw new GeneralSecurityException("Recipient is blocked due to key change: " + recipientId);
        }
        Keybook.PeerKeys peer = keybook.getPeer(recipientId);
        if (peer == null) {
            throw new GeneralSecurityException("No pinned public key for recipient: " + recipientId);
        }
        byte[] encoded = FileTransferProtocol.encodeChunk(chunk);
        try {
            return EnvelopeCrypto.encryptForRecipients(
                    encoded,
                    "file-chunk",
                    roomId,
                    userId,
                    clock.getAsLong(),
                    0L,
                    Map.of(recipientId, peer.rsaPublicKey()),
                    ecdsaKeyPair.getPrivate());
        } finally {
            Aes.zero(encoded);
        }
    }

    /**
     * Encrypts a transient {@code whiteboard} payload for unblocked room recipients.
     */
    public Envelope encryptWhiteboard(
            String roomId, WhiteboardCodec.Payload payload, Collection<String> memberIds)
            throws GeneralSecurityException {
        Map<String, PublicKey> recipients = resolveRecipientKeys(memberIds);
        byte[] encoded = WhiteboardCodec.encode(payload);
        try {
            return EnvelopeCrypto.encryptForRecipients(
                    encoded,
                    "whiteboard",
                    roomId,
                    userId,
                    clock.getAsLong(),
                    0L,
                    recipients,
                    ecdsaKeyPair.getPrivate());
        } finally {
            Aes.zero(encoded);
        }
    }

    /**
     * Encrypts a transient {@code codepad} state payload for unblocked room recipients.
     */
    public Envelope encryptCodePad(
            String roomId, CodePadCodec.CodePadState state, Collection<String> memberIds)
            throws GeneralSecurityException {
        Map<String, PublicKey> recipients = resolveRecipientKeys(memberIds);
        byte[] encoded = CodePadCodec.encode(state);
        try {
            return EnvelopeCrypto.encryptForRecipients(
                    encoded,
                    "codepad",
                    roomId,
                    userId,
                    clock.getAsLong(),
                    0L,
                    recipients,
                    ecdsaKeyPair.getPrivate());
        } finally {
            Aes.zero(encoded);
        }
    }

    public void clearRoomHelloState(String roomId) {
        if (roomId == null) {
            return;
        }
        String prefix = roomId + "\0";
        answeredHellos.removeIf(key -> key.startsWith(prefix));
    }

    public void clearPeerHelloState(String roomId, String peerId) {
        if (roomId == null || peerId == null) {
            return;
        }
        answeredHellos.remove(roomId + "\0" + peerId);
    }

    /**
     * Verifies, checks replay protection, updates {@link Keybook}, and decrypts incoming envelopes.
     */
    public synchronized IncomingResult processIncoming(Envelope envelope) {
        return processIncoming(envelope, clock.getAsLong());
    }

    /**
     * Verifies, checks replay protection, drops already-expired envelopes, and decrypts payloads
     * evaluated against {@code nowMillis}.
     */
    public synchronized IncomingResult processIncoming(Envelope envelope, long nowMillis) {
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
            return new Dropped(roomId, from, keybook.isBlocked(from) ? "peer-blocked" : "unknown-sender");
        }

        // Verify signature FIRST before checking block state, replay, expiry, or decryption.
        if (!Signing.verifyEnvelope(envelope, sender.ecdsaPublicKey())) {
            return new Dropped(roomId, from, "invalid-signature");
        }
        if (keybook.isBlocked(from)) {
            return new Dropped(roomId, from, "peer-blocked");
        }
        if (!replayCache.markSeen(envelope.getSig())) {
            return new Dropped(roomId, from, "replay");
        }

        if ("text".equals(envelope.getType())) {
            long expiresAt = envelope.getExpiresAt();
            if (expiresAt != 0L && (expiresAt < 0L || expiresAt <= nowMillis)) {
                return new Dropped(roomId, from, "expired");
            }
            try {
                String text = EnvelopeCrypto.openText(
                        envelope, userId, rsaKeyPair.getPrivate(), sender.ecdsaPublicKey());
                return new TextMessage(roomId, from, text, envelope.getTs(), expiresAt);
            } catch (GeneralSecurityException e) {
                return new Dropped(roomId, from, "decrypt-failed");
            }
        }

        if ("key-share".equals(envelope.getType())) {
            // Key-share envelopes must be wrapped for one recipient only.
            if (envelope.getWrappedKeys().size() != 1
                    || !envelope.getWrappedKeys().containsKey(userId)) {
                return new Dropped(roomId, from, "not-addressed-to-self");
            }
            byte[] plain = null;
            try {
                plain = EnvelopeCrypto.open(
                        envelope, userId, rsaKeyPair.getPrivate(), sender.ecdsaPublicKey());
                GroupVault.KeySharePayload payload = GroupVault.KeySharePayload.decode(plain);
                return new KeyShareMessage(roomId, from, payload, envelope.getTs());
            } catch (IOException e) {
                return new Dropped(roomId, from, "invalid-key-share");
            } catch (GeneralSecurityException e) {
                return new Dropped(roomId, from, "decrypt-failed");
            } finally {
                Aes.zero(plain);
            }
        }

        if ("file-chunk".equals(envelope.getType())) {
            if (roomId == null || (!roomId.startsWith("dm:") && !roomId.startsWith("p2p:"))) {
                return new Dropped(roomId, from, "file-dm-only");
            }
            if (envelope.getWrappedKeys().size() != 1
                    || !envelope.getWrappedKeys().containsKey(userId)) {
                return new Dropped(roomId, from, "not-addressed-to-self");
            }
            byte[] plain = null;
            try {
                plain = EnvelopeCrypto.open(
                        envelope, userId, rsaKeyPair.getPrivate(), sender.ecdsaPublicKey());
                FileTransferProtocol.FileChunk chunk = FileTransferProtocol.decodeChunk(plain);
                return new FileChunkMessage(roomId, from, chunk, envelope.getTs());
            } catch (IOException e) {
                return new Dropped(roomId, from, "invalid-file-chunk");
            } catch (GeneralSecurityException e) {
                return new Dropped(roomId, from, "decrypt-failed");
            } finally {
                Aes.zero(plain);
            }
        }

        if ("whiteboard".equals(envelope.getType())) {
            byte[] plain = null;
            try {
                plain = EnvelopeCrypto.open(
                        envelope, userId, rsaKeyPair.getPrivate(), sender.ecdsaPublicKey());
                WhiteboardCodec.Payload payload = WhiteboardCodec.decodeOrNull(plain);
                if (payload == null) {
                    return new Dropped(roomId, from, "invalid-whiteboard");
                }
                return new WhiteboardMessage(roomId, from, payload, envelope.getTs());
            } catch (GeneralSecurityException e) {
                return new Dropped(roomId, from, "decrypt-failed");
            } finally {
                Aes.zero(plain);
            }
        }

        if ("codepad".equals(envelope.getType())) {
            byte[] plain = null;
            try {
                plain = EnvelopeCrypto.open(
                        envelope, userId, rsaKeyPair.getPrivate(), sender.ecdsaPublicKey());
                CodePadCodec.CodePadState state = CodePadCodec.decodeOrNull(plain);
                if (state == null) {
                    return new Dropped(roomId, from, "invalid-codepad");
                }
                return new CodePadMessage(roomId, from, state, envelope.getTs());
            } catch (GeneralSecurityException e) {
                return new Dropped(roomId, from, "decrypt-failed");
            } finally {
                Aes.zero(plain);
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
            case MATCHED_EXISTING -> keybook.isBlocked(from)
                    ? new Dropped(roomId, from, "peer-blocked")
                    : new PeerAlreadyPinned(
                            roomId, from, verified.displayName(), answeredHellos.add(answerKey));
            case KEY_CHANGED -> new KeyChanged(roomId, result.keyChangeEvent());
        };
    }
}
