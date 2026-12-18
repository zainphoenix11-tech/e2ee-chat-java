package com.e2ee.client;

import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.ContactStore;
import com.e2ee.common.Envelope;
import com.e2ee.common.FileTransferProtocol;
import com.e2ee.common.PaddingHelper;
import com.e2ee.crypto.Aes;
import com.e2ee.crypto.EnvelopeCrypto;
import com.e2ee.crypto.Fingerprint;
import com.e2ee.crypto.GroupVault;
import com.e2ee.crypto.Keybook;
import com.e2ee.crypto.ReplayCache;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.SecureRandom;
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
                    FileChunkMessage, WhiteboardMessage, CodePadMessage,
                    DummyDropped, FragmentBuffered, Dropped, Ignored {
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

    public record DummyDropped(String roomId, String from) implements IncomingResult {
    }

    public record FragmentBuffered(String roomId, String from, int received, int total)
            implements IncomingResult {
    }

    public record Dropped(String roomId, String from, String reason) implements IncomingResult {
    }

    public record Ignored(String roomId) implements IncomingResult {
    }

    private static final SecureRandom DUMMY_RANDOM = new SecureRandom();

    private final String userId;
    private final String displayName;
    private final KeyPair rsaKeyPair;
    private final KeyPair ecdsaKeyPair;
    private final Keybook keybook = new Keybook();
    private final ReplayCache replayCache = new ReplayCache();
    private final PaddingHelper.FragmentReassembler fragmentReassembler =
            new PaddingHelper.FragmentReassembler();
    private final Set<String> answeredHellos = ConcurrentHashMap.newKeySet();
    private final LongSupplier clock;
    private volatile boolean trafficPaddingEnabled;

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

    public boolean isTrafficPaddingEnabled() {
        return trafficPaddingEnabled;
    }

    public void setTrafficPaddingEnabled(boolean trafficPaddingEnabled) {
        this.trafficPaddingEnabled = trafficPaddingEnabled;
    }

    public Envelope createHello(String roomId) throws GeneralSecurityException {
        Envelope hello = EnvelopeCrypto.buildHello(
                roomId,
                userId,
                displayName,
                rsaKeyPair.getPublic(),
                ecdsaKeyPair.getPublic(),
                ecdsaKeyPair.getPrivate(),
                clock.getAsLong());
        return trafficPaddingEnabled ? PaddingHelper.padEnvelope(hello) : hello;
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

    public List<Envelope> encryptTextFrames(
            String roomId, String text, Collection<String> memberIds, long expiresAt)
            throws GeneralSecurityException {
        if (text == null) {
            throw new IllegalArgumentException("Message text must not be null");
        }
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        try {
            return encryptTextFrames(roomId, utf8, memberIds, expiresAt);
        } finally {
            Aes.zero(utf8);
        }
    }

    public List<Envelope> encryptTextFrames(
            String roomId, byte[] utf8Bytes, Collection<String> memberIds, long expiresAt)
            throws GeneralSecurityException {
        if (expiresAt < 0L) {
            throw new IllegalArgumentException("expiresAt must be non-negative");
        }
        Map<String, PublicKey> recipients = resolveRecipientKeys(memberIds);
        return encryptOutgoingFrames(utf8Bytes, "text", roomId, expiresAt, recipients);
    }

    public List<Envelope> encryptKeyShareFrames(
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
            return encryptOutgoingFrames(
                    encoded, "key-share", roomId, 0L, Map.of(recipientId, peer.rsaPublicKey()));
        } finally {
            Aes.zero(encoded);
        }
    }

    public List<Envelope> encryptFileChunkFrames(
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
            return encryptOutgoingFrames(
                    encoded, "file-chunk", roomId, 0L, Map.of(recipientId, peer.rsaPublicKey()));
        } finally {
            Aes.zero(encoded);
        }
    }

    public List<Envelope> encryptWhiteboardFrames(
            String roomId, WhiteboardCodec.Payload payload, Collection<String> memberIds)
            throws GeneralSecurityException {
        Map<String, PublicKey> recipients = resolveRecipientKeys(memberIds);
        byte[] encoded = WhiteboardCodec.encode(payload);
        try {
            return encryptOutgoingFrames(encoded, "whiteboard", roomId, 0L, recipients);
        } finally {
            Aes.zero(encoded);
        }
    }

    public List<Envelope> encryptCodePadFrames(
            String roomId, CodePadCodec.CodePadState state, Collection<String> memberIds)
            throws GeneralSecurityException {
        Map<String, PublicKey> recipients = resolveRecipientKeys(memberIds);
        byte[] encoded = CodePadCodec.encode(state);
        try {
            return encryptOutgoingFrames(encoded, "codepad", roomId, 0L, recipients);
        } finally {
            Aes.zero(encoded);
        }
    }

    /**
     * Encrypts and signs a fixed-size 8192-byte {@code dummy} cover-traffic envelope for
     * unblocked peers in {@code memberIds}.
     */
    public Envelope encryptDummy(String roomId, Collection<String> memberIds)
            throws GeneralSecurityException {
        Map<String, PublicKey> recipients = resolveRecipientKeys(memberIds);
        byte[] dummyBytes = new byte[32 + DUMMY_RANDOM.nextInt(97)];
        DUMMY_RANDOM.nextBytes(dummyBytes);
        try {
            Envelope raw = EnvelopeCrypto.encryptForRecipients(
                    dummyBytes,
                    "dummy",
                    roomId,
                    userId,
                    clock.getAsLong(),
                    0L,
                    recipients,
                    ecdsaKeyPair.getPrivate());
            return PaddingHelper.padEnvelope(raw);
        } finally {
            Aes.zero(dummyBytes);
        }
    }

    private List<Envelope> encryptOutgoingFrames(
            byte[] plaintext,
            String type,
            String roomId,
            long expiresAt,
            Map<String, PublicKey> recipients) throws GeneralSecurityException {
        long ts = clock.getAsLong();
        if (!trafficPaddingEnabled) {
            return List.of(EnvelopeCrypto.encryptForRecipients(
                    plaintext, type, roomId, userId, ts, expiresAt, recipients, ecdsaKeyPair.getPrivate()));
        }
        int maxPlain = PaddingHelper.maxPlaintextBytes(type, roomId, userId, recipients.keySet());
        List<byte[]> slices = PaddingHelper.splitPlaintextIfNeeded(plaintext, maxPlain);
        List<Envelope> envelopes = new ArrayList<>(slices.size());
        for (byte[] slice : slices) {
            try {
                Envelope raw = EnvelopeCrypto.encryptForRecipients(
                        slice, type, roomId, userId, ts, expiresAt, recipients, ecdsaKeyPair.getPrivate());
                envelopes.add(PaddingHelper.padEnvelope(raw));
            } finally {
                Aes.zero(slice);
            }
        }
        return List.copyOf(envelopes);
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

        String type = envelope.getType();
        if ("dummy".equals(type)) {
            return new DummyDropped(roomId, from);
        }

        long expiresAt = envelope.getExpiresAt();
        if ("text".equals(type)) {
            if (expiresAt != 0L && (expiresAt < 0L || expiresAt <= nowMillis)) {
                return new Dropped(roomId, from, "expired");
            }
        } else if ("key-share".equals(type)) {
            // Key-share envelopes must be wrapped for one recipient only.
            if (envelope.getWrappedKeys().size() != 1
                    || !envelope.getWrappedKeys().containsKey(userId)) {
                return new Dropped(roomId, from, "not-addressed-to-self");
            }
        } else if ("file-chunk".equals(type)) {
            if (roomId == null || (!roomId.startsWith("dm:") && !roomId.startsWith("p2p:"))) {
                return new Dropped(roomId, from, "file-dm-only");
            }
            if (envelope.getWrappedKeys().size() != 1
                    || !envelope.getWrappedKeys().containsKey(userId)) {
                return new Dropped(roomId, from, "not-addressed-to-self");
            }
        } else if (!"whiteboard".equals(type) && !"codepad".equals(type)) {
            return new Dropped(roomId, from, "unsupported-type");
        }

        byte[] plain = null;
        byte[] assembled = null;
        try {
            plain = EnvelopeCrypto.open(
                    envelope, userId, rsaKeyPair.getPrivate(), sender.ecdsaPublicKey());
            byte[] completePayload = plain;
            if (PaddingHelper.hasFragmentMagic(plain)) {
                PaddingHelper.Fragment fragment = PaddingHelper.decodeFragmentOrNull(plain);
                if (fragment == null) {
                    return new Dropped(roomId, from, "invalid-fragment");
                }
                PaddingHelper.ReassemblyResult reassembly =
                        fragmentReassembler.ingest(roomId, from, type, fragment, nowMillis);
                switch (reassembly.status()) {
                    case BUFFERED, DUPLICATE -> {
                        return new FragmentBuffered(
                                roomId, from, reassembly.received(), reassembly.total());
                    }
                    case INVALID -> {
                        return new Dropped(roomId, from, "invalid-fragment");
                    }
                    case COMPLETE -> {
                        assembled = reassembly.assembledBytes();
                        completePayload = assembled;
                    }
                }
            }
            return decodeDecryptedPayload(
                    type, roomId, from, envelope.getTs(), expiresAt, completePayload);
        } catch (GeneralSecurityException e) {
            return new Dropped(roomId, from, "decrypt-failed");
        } finally {
            Aes.zero(plain);
            Aes.zero(assembled);
        }
    }

    private IncomingResult decodeDecryptedPayload(
            String type, String roomId, String from, long ts, long expiresAt, byte[] plain) {
        return switch (type) {
            case "text" -> new TextMessage(
                    roomId, from, new String(plain, StandardCharsets.UTF_8), ts, expiresAt);
            case "key-share" -> {
                try {
                    yield new KeyShareMessage(roomId, from, GroupVault.KeySharePayload.decode(plain), ts);
                } catch (IOException e) {
                    yield new Dropped(roomId, from, "invalid-key-share");
                }
            }
            case "file-chunk" -> {
                try {
                    yield new FileChunkMessage(roomId, from, FileTransferProtocol.decodeChunk(plain), ts);
                } catch (IOException e) {
                    yield new Dropped(roomId, from, "invalid-file-chunk");
                }
            }
            case "whiteboard" -> {
                WhiteboardCodec.Payload payload = WhiteboardCodec.decodeOrNull(plain);
                yield payload == null
                        ? new Dropped(roomId, from, "invalid-whiteboard")
                        : new WhiteboardMessage(roomId, from, payload, ts);
            }
            case "codepad" -> {
                CodePadCodec.CodePadState state = CodePadCodec.decodeOrNull(plain);
                yield state == null
                        ? new Dropped(roomId, from, "invalid-codepad")
                        : new CodePadMessage(roomId, from, state, ts);
            }
            default -> new Dropped(roomId, from, "unsupported-type");
        };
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
