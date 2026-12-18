package com.e2ee.client.store;

import com.e2ee.crypto.Keybook;
import com.e2ee.crypto.ReplayCache;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;

import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Per-account encrypted storage under {@code %USERPROFILE%\.e2ee-chat\<username>\}.
 *
 * <p>All sensitive files (RSA &amp; ECDSA private keys, last 1,000 messages per room, pinned peer
 * keys, verified fingerprints, and replay cache) are encrypted with AES-256-GCM under a separate
 * vault key derived via PBKDF2 with a random salt and the {@code "vault"} domain label.
 */
public final class AccountStorage {

    public static final int MAX_HISTORY_PER_ROOM = 1000;
    private static final String VAULT_OK_MARKER = "E2EE-VAULT-OK-V1";

    private static final String FILE_SALT = "vault-salt.bin";
    private static final String FILE_VAULT_OK = "vault-ok.dat";
    private static final String FILE_IDENTITY = "identity.dat";
    private static final String FILE_PINNED_PEERS = "pinned-peers.dat";
    private static final String FILE_VERIFIED = "verified-fingerprints.dat";
    private static final String FILE_REPLAY = "replay-cache.dat";
    private static final String FILE_RECEIVED_SHARES = "received-shares.dat";
    private static final String FILE_TRAFFIC_PADDING = "traffic-padding.dat";
    private static final String FILE_DURESS = "duress.dat";
    private static final String DIR_HISTORY = "history";

    public record TrafficPaddingSettings(boolean paddingEnabled, boolean dummyEnabled, long dummyIntervalMs) {
        public static TrafficPaddingSettings defaults() {
            return new TrafficPaddingSettings(true, true, 3_000L);
        }
    }

    public record StoredMessage(String from, String text, long ts, boolean own, long expiresAt) {
    }

    public record ReceivedShare(
            String id,
            String vaultId,
            int shareIndex,
            int threshold,
            int total,
            String from,
            String share,
            long receivedAtMs) {
    }

    public record UnlockedAccount(
            String username,
            SecretKey vaultKey,
            KeyPair rsaKeyPair,
            KeyPair ecdsaKeyPair,
            List<Keybook.PeerKeys> pinnedPeers,
            Map<String, String> verifiedFingerprints,
            List<byte[]> replaySignatures,
            Map<String, List<StoredMessage>> roomHistories,
            List<ContactStore.Contact> contacts,
            List<ReceivedShare> receivedShares) {

        public UnlockedAccount(
                String username,
                SecretKey vaultKey,
                KeyPair rsaKeyPair,
                KeyPair ecdsaKeyPair,
                List<Keybook.PeerKeys> pinnedPeers,
                Map<String, String> verifiedFingerprints,
                List<byte[]> replaySignatures,
                Map<String, List<StoredMessage>> roomHistories) {
            this(
                    username,
                    vaultKey,
                    rsaKeyPair,
                    ecdsaKeyPair,
                    pinnedPeers,
                    verifiedFingerprints,
                    replaySignatures,
                    roomHistories,
                    List.of(),
                    List.of());
        }

        public UnlockedAccount(
                String username,
                SecretKey vaultKey,
                KeyPair rsaKeyPair,
                KeyPair ecdsaKeyPair,
                List<Keybook.PeerKeys> pinnedPeers,
                Map<String, String> verifiedFingerprints,
                List<byte[]> replaySignatures,
                Map<String, List<StoredMessage>> roomHistories,
                List<ContactStore.Contact> contacts) {
            this(
                    username,
                    vaultKey,
                    rsaKeyPair,
                    ecdsaKeyPair,
                    pinnedPeers,
                    verifiedFingerprints,
                    replaySignatures,
                    roomHistories,
                    contacts,
                    List.of());
        }
    }

    private final String username;
    private final Path accountDir;

    public AccountStorage(String username) {
        this(username, defaultAccountDir(username));
    }

    public AccountStorage(String username, Path accountDir) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username must not be blank");
        }
        this.username = username.trim().toLowerCase(Locale.ROOT);
        this.accountDir = accountDir;
    }

    public static Path defaultAccountDir(String username) {
        String canonical = username.trim().toLowerCase(Locale.ROOT);
        return Path.of(System.getProperty("user.home"), ".e2ee-chat", canonical);
    }

    public String getUsername() {
        return username;
    }

    public Path getAccountDir() {
        return accountDir;
    }

    public boolean exists() {
        return Files.exists(accountDir.resolve(FILE_SALT))
                && Files.exists(accountDir.resolve(FILE_VAULT_OK))
                && Files.exists(accountDir.resolve(FILE_IDENTITY));
    }

    public synchronized UnlockedAccount initializeNew(
            char[] password, KeyPair rsaKeyPair, KeyPair ecdsaKeyPair)
            throws IOException, GeneralSecurityException {
        Files.createDirectories(accountDir);
        Files.createDirectories(accountDir.resolve(DIR_HISTORY));

        byte[] salt = AuthCrypto.createVaultSalt();
        LocalVault.writeRawAtomic(accountDir.resolve(FILE_SALT), salt);

        SecretKey vaultKey = AuthCrypto.deriveVaultKey(password, salt);
        LocalVault.writeEncryptedRecord(
                accountDir.resolve(FILE_VAULT_OK),
                vaultKey,
                "vault-ok",
                VAULT_OK_MARKER.getBytes(StandardCharsets.UTF_8));

        saveIdentity(vaultKey, rsaKeyPair, ecdsaKeyPair);
        savePinnedPeers(vaultKey, List.of());
        saveVerifiedFingerprints(vaultKey, Map.of());
        saveReplayCache(vaultKey, List.of());
        saveContacts(vaultKey, List.of());
        saveReceivedShares(vaultKey, List.of());

        return new UnlockedAccount(
                username,
                vaultKey,
                rsaKeyPair,
                ecdsaKeyPair,
                List.of(),
                Map.of(),
                List.of(),
                Map.of(),
                List.of(),
                List.of());
    }

    public synchronized UnlockedAccount unlock(char[] password)
            throws IOException, GeneralSecurityException {
        if (!exists()) {
            throw new IOException("No local account vault exists for " + username);
        }
        byte[] salt = Files.readAllBytes(accountDir.resolve(FILE_SALT));
        SecretKey vaultKey = AuthCrypto.deriveVaultKey(password, salt);

        byte[] checkBytes = LocalVault.readEncryptedRecord(
                accountDir.resolve(FILE_VAULT_OK), vaultKey, "vault-ok");
        String checkText = new String(checkBytes, StandardCharsets.UTF_8);
        if (!VAULT_OK_MARKER.equals(checkText)) {
            throw new LocalVault.WrongVaultPasswordException("Vault verification marker mismatch");
        }

        KeyPair[] keys = loadIdentity(vaultKey);
        List<Keybook.PeerKeys> pinned = loadPinnedPeers(vaultKey);
        Map<String, String> verified = loadVerifiedFingerprints(vaultKey);
        List<byte[]> replay = loadReplayCache(vaultKey);
        Map<String, List<StoredMessage>> histories = loadAllHistories(vaultKey);
        List<ContactStore.Contact> contacts = ContactStore.loadEncrypted(accountDir, vaultKey);
        List<ReceivedShare> receivedShares = loadReceivedShares(vaultKey);

        return new UnlockedAccount(
                username,
                vaultKey,
                keys[0],
                keys[1],
                pinned,
                verified,
                replay,
                histories,
                contacts,
                receivedShares);
    }

    public synchronized void saveIdentity(SecretKey vaultKey, KeyPair rsa, KeyPair ecdsa)
            throws IOException, GeneralSecurityException {
        byte[] rsaPriv = rsa.getPrivate().getEncoded();
        byte[] rsaPub = Rsa.encodePublicKey(rsa.getPublic());
        byte[] ecdsaPriv = ecdsa.getPrivate().getEncoded();
        byte[] ecdsaPub = Signing.encodePublicKey(ecdsa.getPublic());

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            writeBytes(out, rsaPriv);
            writeBytes(out, rsaPub);
            writeBytes(out, ecdsaPriv);
            writeBytes(out, ecdsaPub);
            out.flush();
            byte[] encoded = baos.toByteArray();
            try {
                LocalVault.writeEncryptedRecord(
                        accountDir.resolve(FILE_IDENTITY), vaultKey, "identity", encoded);
            } finally {
                Arrays.fill(encoded, (byte) 0);
            }
        } finally {
            Arrays.fill(rsaPriv, (byte) 0);
            Arrays.fill(ecdsaPriv, (byte) 0);
        }
    }

    private KeyPair[] loadIdentity(SecretKey vaultKey)
            throws IOException, GeneralSecurityException {
        byte[] plain = LocalVault.readEncryptedRecord(
                accountDir.resolve(FILE_IDENTITY), vaultKey, "identity");
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
            byte[] rsaPrivBytes = readBytes(in, 8192);
            byte[] rsaPubBytes = readBytes(in, Rsa.MAX_SPKI_BYTES);
            byte[] ecdsaPrivBytes = readBytes(in, 4096);
            byte[] ecdsaPubBytes = readBytes(in, Signing.MAX_SPKI_BYTES);

            try {
                PrivateKey rsaPriv = KeyFactory.getInstance("RSA")
                        .generatePrivate(new PKCS8EncodedKeySpec(rsaPrivBytes));
                PublicKey rsaPub = Rsa.decodePublicKey(rsaPubBytes);
                PrivateKey ecdsaPriv = KeyFactory.getInstance("EC")
                        .generatePrivate(new PKCS8EncodedKeySpec(ecdsaPrivBytes));
                PublicKey ecdsaPub = Signing.decodePublicKey(ecdsaPubBytes);
                return new KeyPair[] {
                    new KeyPair(rsaPub, rsaPriv),
                    new KeyPair(ecdsaPub, ecdsaPriv)
                };
            } finally {
                Arrays.fill(rsaPrivBytes, (byte) 0);
                Arrays.fill(ecdsaPrivBytes, (byte) 0);
            }
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    public synchronized void savePinnedPeers(SecretKey vaultKey, Collection<Keybook.PeerKeys> peers)
            throws IOException, GeneralSecurityException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeInt(peers.size());
            for (Keybook.PeerKeys peer : peers) {
                out.writeUTF(peer.userId());
                out.writeUTF(peer.displayName());
                writeBytes(out, peer.rsaSpki());
                writeBytes(out, peer.ecdsaSpki());
            }
            out.flush();
        }
        LocalVault.writeEncryptedRecord(
                accountDir.resolve(FILE_PINNED_PEERS), vaultKey, "pinned-peers", baos.toByteArray());
    }

    private List<Keybook.PeerKeys> loadPinnedPeers(SecretKey vaultKey)
            throws IOException, GeneralSecurityException {
        Path file = accountDir.resolve(FILE_PINNED_PEERS);
        if (!Files.exists(file)) {
            return List.of();
        }
        byte[] plain = LocalVault.readEncryptedRecord(file, vaultKey, "pinned-peers");
        List<Keybook.PeerKeys> out = new ArrayList<>();
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
            int count = in.readInt();
            if (count < 0 || count > 10_000) {
                throw new IOException("Invalid pinned peer count");
            }
            for (int i = 0; i < count; i++) {
                String userId = in.readUTF();
                String displayName = in.readUTF();
                byte[] rsaSpki = readBytes(in, Rsa.MAX_SPKI_BYTES);
                byte[] ecdsaSpki = readBytes(in, Signing.MAX_SPKI_BYTES);
                out.add(new Keybook.PeerKeys(
                        userId,
                        displayName,
                        Rsa.decodePublicKey(rsaSpki),
                        Signing.decodePublicKey(ecdsaSpki),
                        rsaSpki,
                        ecdsaSpki));
            }
        }
        return out;
    }

    public synchronized void saveVerifiedFingerprints(
            SecretKey vaultKey, Map<String, String> verified)
            throws IOException, GeneralSecurityException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeInt(verified.size());
            for (Map.Entry<String, String> entry : verified.entrySet()) {
                out.writeUTF(entry.getKey());
                out.writeUTF(entry.getValue());
            }
            out.flush();
        }
        LocalVault.writeEncryptedRecord(
                accountDir.resolve(FILE_VERIFIED),
                vaultKey,
                "verified-fingerprints",
                baos.toByteArray());
    }

    private Map<String, String> loadVerifiedFingerprints(SecretKey vaultKey)
            throws IOException, GeneralSecurityException {
        Path file = accountDir.resolve(FILE_VERIFIED);
        if (!Files.exists(file)) {
            return Map.of();
        }
        byte[] plain = LocalVault.readEncryptedRecord(file, vaultKey, "verified-fingerprints");
        Map<String, String> out = new LinkedHashMap<>();
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
            int count = in.readInt();
            if (count < 0 || count > 10_000) {
                throw new IOException("Invalid verified count");
            }
            for (int i = 0; i < count; i++) {
                out.put(in.readUTF(), in.readUTF());
            }
        }
        return out;
    }

    public synchronized void saveReplayCache(SecretKey vaultKey, List<byte[]> signatures)
            throws IOException, GeneralSecurityException {
        int start = Math.max(0, signatures.size() - ReplayCache.DEFAULT_CAPACITY);
        List<byte[]> bounded = signatures.subList(start, signatures.size());

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeInt(bounded.size());
            for (byte[] sig : bounded) {
                writeBytes(out, sig);
            }
            out.flush();
        }
        LocalVault.writeEncryptedRecord(
                accountDir.resolve(FILE_REPLAY), vaultKey, "replay-cache", baos.toByteArray());
    }

    private List<byte[]> loadReplayCache(SecretKey vaultKey)
            throws IOException, GeneralSecurityException {
        Path file = accountDir.resolve(FILE_REPLAY);
        if (!Files.exists(file)) {
            return List.of();
        }
        byte[] plain = LocalVault.readEncryptedRecord(file, vaultKey, "replay-cache");
        List<byte[]> out = new ArrayList<>();
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
            int count = in.readInt();
            if (count < 0 || count > ReplayCache.DEFAULT_CAPACITY) {
                throw new IOException("Invalid replay cache count");
            }
            for (int i = 0; i < count; i++) {
                out.add(readBytes(in, 512));
            }
        }
        return out;
    }

    public synchronized void saveContacts(SecretKey vaultKey, Collection<ContactStore.Contact> contacts)
            throws IOException, GeneralSecurityException {
        ContactStore.saveEncrypted(accountDir, vaultKey, contacts);
    }

    public synchronized List<ContactStore.Contact> loadContacts(SecretKey vaultKey)
            throws IOException, GeneralSecurityException {
        return ContactStore.loadEncrypted(accountDir, vaultKey);
    }

    public synchronized boolean verifyVaultPassword(char[] password)
            throws IOException, GeneralSecurityException {
        if (password == null || password.length == 0 || !exists()) {
            return false;
        }
        byte[] salt = Files.readAllBytes(accountDir.resolve(FILE_SALT));
        SecretKey candidateKey = AuthCrypto.deriveVaultKey(password, salt);
        try {
            byte[] checkBytes = LocalVault.readEncryptedRecord(
                    accountDir.resolve(FILE_VAULT_OK), candidateKey, "vault-ok");
            return VAULT_OK_MARKER.equals(new String(checkBytes, StandardCharsets.UTF_8));
        } catch (LocalVault.WrongVaultPasswordException e) {
            return false;
        }
    }

    /**
     * Verifies the account's normal password against the encrypted local vault, then stores ONLY
     * a salted PBKDF2-HMAC-SHA256 hash of {@code duressPassword}.
     */
    public synchronized void saveDuressPassword(char[] currentPassword, char[] duressPassword)
            throws IOException, GeneralSecurityException {
        if (!verifyVaultPassword(currentPassword)) {
            throw new LocalVault.WrongVaultPasswordException("Current normal password is incorrect.");
        }
        if (duressPassword == null || duressPassword.length < AuthCrypto.MIN_DURESS_PASSWORD_LENGTH) {
            throw new IllegalArgumentException(
                    "Duress password must be at least " + AuthCrypto.MIN_DURESS_PASSWORD_LENGTH + " characters.");
        }
        if (Arrays.equals(currentPassword, duressPassword)) {
            throw new IllegalArgumentException("Duress password must differ from your normal password.");
        }
        LocalVault.DuressRecord record = AuthCrypto.createDuressRecord(duressPassword);
        LocalVault.writeDuressRecord(accountDir.resolve(FILE_DURESS), record);
    }

    public synchronized LocalVault.DuressRecord loadDuressRecord() {
        return LocalVault.readDuressRecord(accountDir.resolve(FILE_DURESS));
    }

    public synchronized void saveTrafficPaddingSettings(
            SecretKey vaultKey, TrafficPaddingSettings settings)
            throws IOException, GeneralSecurityException {
        if (vaultKey == null || settings == null) {
            return;
        }
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeBoolean(settings.paddingEnabled());
            out.writeBoolean(settings.dummyEnabled());
            out.writeLong(settings.dummyIntervalMs());
            out.flush();
        }
        LocalVault.writeEncryptedRecord(
                accountDir.resolve(FILE_TRAFFIC_PADDING),
                vaultKey,
                "traffic-padding",
                baos.toByteArray());
    }

    public synchronized TrafficPaddingSettings loadTrafficPaddingSettings(SecretKey vaultKey)
            throws IOException, GeneralSecurityException {
        Path file = accountDir.resolve(FILE_TRAFFIC_PADDING);
        if (vaultKey == null || !Files.exists(file)) {
            return TrafficPaddingSettings.defaults();
        }
        byte[] plain = LocalVault.readEncryptedRecord(file, vaultKey, "traffic-padding");
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
            boolean padding = in.readBoolean();
            boolean dummy = in.readBoolean();
            long interval = in.readLong();
            if (interval < 1_000L || interval > 30_000L) {
                interval = 3_000L;
            }
            return new TrafficPaddingSettings(padding, dummy, interval);
        }
    }

    /**
     * Panic wipe: removes the entire local account directory (keys, history, contacts, duress hash).
     */
    public synchronized void wipeAccountDirectory() throws IOException {
        LocalVault.deleteDirectoryRecursively(accountDir);
    }

    public synchronized void saveReceivedShares(SecretKey vaultKey, Collection<ReceivedShare> shares)
            throws IOException, GeneralSecurityException {
        List<ReceivedShare> bounded = new ArrayList<>();
        if (shares != null) {
            for (ReceivedShare share : shares) {
                if (share != null) {
                    bounded.add(share);
                    if (bounded.size() >= 200) {
                        break;
                    }
                }
            }
        }
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeInt(bounded.size());
            for (ReceivedShare s : bounded) {
                out.writeUTF(s.id());
                out.writeUTF(s.vaultId());
                out.writeInt(s.shareIndex());
                out.writeInt(s.threshold());
                out.writeInt(s.total());
                out.writeUTF(s.from());
                out.writeUTF(s.share());
                out.writeLong(s.receivedAtMs());
            }
            out.flush();
        }
        LocalVault.writeEncryptedRecord(
                accountDir.resolve(FILE_RECEIVED_SHARES),
                vaultKey,
                "received-shares",
                baos.toByteArray());
    }

    public synchronized List<ReceivedShare> loadReceivedShares(SecretKey vaultKey)
            throws IOException, GeneralSecurityException {
        Path file = accountDir.resolve(FILE_RECEIVED_SHARES);
        if (!Files.exists(file)) {
            return List.of();
        }
        byte[] plain = LocalVault.readEncryptedRecord(file, vaultKey, "received-shares");
        List<ReceivedShare> out = new ArrayList<>();
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
            int count = in.readInt();
            if (count < 0 || count > 200) {
                throw new IOException("Invalid received share count");
            }
            for (int i = 0; i < count; i++) {
                String id = in.readUTF();
                String vaultId = in.readUTF();
                int shareIndex = in.readInt();
                int threshold = in.readInt();
                int total = in.readInt();
                String from = in.readUTF();
                String share = in.readUTF();
                long receivedAt = in.readLong();
                out.add(new ReceivedShare(id, vaultId, shareIndex, threshold, total, from, share, receivedAt));
            }
        }
        return out;
    }

    public synchronized void deleteRoomHistory(String roomId) throws IOException {
        if (roomId == null || roomId.isBlank()) {
            return;
        }
        Files.deleteIfExists(historyFileForRoom(roomId));
    }

    public synchronized void saveRoomHistory(
            SecretKey vaultKey, String roomId, List<StoredMessage> messages)
            throws IOException, GeneralSecurityException {
        List<StoredMessage> persistable = new ArrayList<>();
        for (StoredMessage msg : messages) {
            // Never persist ephemeral messages (expiresAt != 0).
            if (msg.expiresAt() == 0L) {
                persistable.add(msg);
            }
        }
        if (persistable.size() > MAX_HISTORY_PER_ROOM) {
            persistable = persistable.subList(
                    persistable.size() - MAX_HISTORY_PER_ROOM, persistable.size());
        }

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeUTF(roomId);
            out.writeInt(persistable.size());
            for (StoredMessage msg : persistable) {
                out.writeUTF(msg.from());
                out.writeUTF(msg.text());
                out.writeLong(msg.ts());
                out.writeBoolean(msg.own());
            }
            out.flush();
        }
        LocalVault.writeEncryptedRecord(
                historyFileForRoom(roomId),
                vaultKey,
                "history:" + roomId,
                baos.toByteArray());
    }

    public synchronized List<StoredMessage> loadRoomHistory(SecretKey vaultKey, String roomId)
            throws IOException, GeneralSecurityException {
        Path file = historyFileForRoom(roomId);
        if (!Files.exists(file)) {
            return List.of();
        }
        return readHistoryFile(file, vaultKey, roomId);
    }

    public synchronized void appendRoomMessage(
            SecretKey vaultKey, String roomId, StoredMessage message)
            throws IOException, GeneralSecurityException {
        if (message == null || message.expiresAt() != 0L) {
            return;
        }
        List<StoredMessage> existing = new ArrayList<>(loadRoomHistory(vaultKey, roomId));
        existing.add(message);
        saveRoomHistory(vaultKey, roomId, existing);
    }

    private Map<String, List<StoredMessage>> loadAllHistories(SecretKey vaultKey)
            throws IOException, GeneralSecurityException {
        Path histDir = accountDir.resolve(DIR_HISTORY);
        if (!Files.isDirectory(histDir)) {
            return Map.of();
        }
        Map<String, List<StoredMessage>> out = new LinkedHashMap<>();
        try (Stream<Path> files = Files.list(histDir)) {
            for (Path file : files.toList()) {
                String name = file.getFileName().toString();
                if (!name.endsWith(".dat")) {
                    continue;
                }
                String hex = name.substring(0, name.length() - 4);
                String roomId = decodeHexUtf8(hex);
                if (roomId == null) {
                    continue;
                }
                out.put(roomId, readHistoryFile(file, vaultKey, roomId));
            }
        }
        return out;
    }

    private List<StoredMessage> readHistoryFile(Path file, SecretKey vaultKey, String roomId)
            throws IOException, GeneralSecurityException {
        byte[] plain = LocalVault.readEncryptedRecord(file, vaultKey, "history:" + roomId);
        List<StoredMessage> out = new ArrayList<>();
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
            String storedRoom = in.readUTF();
            if (!roomId.equals(storedRoom)) {
                throw new IOException("History room mismatch");
            }
            int count = in.readInt();
            if (count < 0 || count > MAX_HISTORY_PER_ROOM) {
                throw new IOException("Invalid history message count");
            }
            for (int i = 0; i < count; i++) {
                String from = in.readUTF();
                String text = in.readUTF();
                long ts = in.readLong();
                boolean own = in.readBoolean();
                out.add(new StoredMessage(from, text, ts, own, 0L));
            }
        }
        return out;
    }

    private Path historyFileForRoom(String roomId) {
        return accountDir.resolve(DIR_HISTORY).resolve(encodeHexUtf8(roomId) + ".dat");
    }

    private static String encodeHexUtf8(String s) {
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }

    private static String decodeHexUtf8(String hex) {
        if (hex.length() % 2 != 0 || hex.isEmpty()) {
            return null;
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                return null;
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return new String(out, StandardCharsets.UTF_8);
    }

    private static void writeBytes(DataOutputStream out, byte[] bytes) throws IOException {
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static byte[] readBytes(DataInputStream in, int maxLen) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > maxLen) {
            throw new IOException("Invalid length: " + len);
        }
        byte[] out = in.readNBytes(len);
        if (out.length != len) {
            throw new IOException("Unexpected EOF reading byte field");
        }
        return out;
    }
}
