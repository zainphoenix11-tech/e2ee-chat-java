package com.e2ee.server;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Thread-safe account repository backed by an atomic binary file in {@code server-data/}.
 *
 * <p>Stores only a salted PBKDF2-HMAC-SHA256 hash of each client's derived 32-byte
 * {@code loginSecret} (never raw passwords or unhashed login secrets) alongside public SPKI keys.
 * Unknown-username login lookups still execute PBKDF2 against a dummy record so timing and error
 * behavior match wrong-password lookups.
 */
public final class AccountStore {

    public static final Pattern USERNAME_PATTERN = Pattern.compile("^[A-Za-z0-9_]{3,32}$");
    public static final int LOGIN_SECRET_BYTES = 32;
    public static final int SALT_BYTES = 16;
    public static final int HASH_BITS = 256;
    public static final int SERVER_PBKDF2_ITERATIONS = 100_000;
    public static final int MAX_PUBLIC_KEY_B64_CHARS = 4096;

    private static final int FILE_MAGIC = 0x45324143; // "E2AC"
    private static final int FILE_VERSION = 1;

    public record PublicKeys(String username, String rsaPublicKeyB64, String ecdsaPublicKeyB64) {
    }

    private record AccountRecord(
            String username,
            byte[] salt,
            byte[] hash,
            long createdAtMs,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64) {
    }

    public static final class AccountExistsException extends Exception {
        private static final long serialVersionUID = 1L;

        public AccountExistsException(String username) {
            super("Account already exists: " + username);
        }
    }

    private final Path storeFile;
    private final Map<String, AccountRecord> accounts = new LinkedHashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final byte[] dummySalt;
    private final byte[] dummyHash;

    public AccountStore(Path dataDir) throws IOException {
        this.storeFile = dataDir == null ? null : dataDir.resolve("accounts.bin");
        this.dummySalt = new byte[SALT_BYTES];
        this.random.nextBytes(this.dummySalt);
        this.dummyHash = pbkdf2(new byte[LOGIN_SECRET_BYTES], this.dummySalt);
        if (this.storeFile != null) {
            loadFromDisk();
        }
    }

    public static boolean isValidUsername(String username) {
        return username != null && USERNAME_PATTERN.matcher(username).matches();
    }

    public static String canonicalUsername(String username) {
        return username.trim().toLowerCase(Locale.ROOT);
    }

    public static byte[] decodeLoginSecret(String loginSecretB64) {
        if (loginSecretB64 == null || loginSecretB64.isEmpty() || loginSecretB64.length() > 128) {
            return null;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(loginSecretB64);
            if (decoded.length != LOGIN_SECRET_BYTES) {
                Arrays.fill(decoded, (byte) 0);
                return null;
            }
            return decoded;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public static boolean isValidPublicKeyB64(String b64) {
        if (b64 == null || b64.length() < 4 || b64.length() > MAX_PUBLIC_KEY_B64_CHARS) {
            return false;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(b64);
            return decoded.length > 0 && Base64.getEncoder().encodeToString(decoded).equals(b64);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public synchronized void createAccount(
            String username,
            String loginSecretB64,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64,
            long createdAtMs) throws AccountExistsException, IOException {
        if (!isValidUsername(username)) {
            throw new IllegalArgumentException("Username must match ^[A-Za-z0-9_]{3,32}$");
        }
        if (!isValidPublicKeyB64(rsaPublicKeyB64) || !isValidPublicKeyB64(ecdsaPublicKeyB64)) {
            throw new IllegalArgumentException("Invalid public key encoding");
        }
        byte[] secretBytes = decodeLoginSecret(loginSecretB64);
        if (secretBytes == null) {
            throw new IllegalArgumentException("Invalid loginSecret encoding");
        }
        try {
            String canonical = canonicalUsername(username);
            if (accounts.containsKey(canonical)) {
                throw new AccountExistsException(canonical);
            }
            byte[] salt = new byte[SALT_BYTES];
            random.nextBytes(salt);
            byte[] hash = pbkdf2(secretBytes, salt);
            accounts.put(canonical, new AccountRecord(
                    canonical, salt, hash, createdAtMs, rsaPublicKeyB64, ecdsaPublicKeyB64));
            flushToDisk();
        } finally {
            Arrays.fill(secretBytes, (byte) 0);
        }
    }

    /**
     * Verifies {@code loginSecretB64} for {@code username}. Runs PBKDF2 even when the username is
     * missing so callers cannot distinguish unknown users from wrong passwords by timing.
     */
    public PublicKeys verifyLogin(String username, String loginSecretB64) {
        if (!isValidUsername(username)) {
            return null;
        }
        byte[] secretBytes = decodeLoginSecret(loginSecretB64);
        if (secretBytes == null) {
            return null;
        }
        try {
            String canonical = canonicalUsername(username);
            AccountRecord record;
            synchronized (this) {
                record = accounts.get(canonical);
            }
            byte[] salt = record != null ? record.salt : dummySalt;
            byte[] expectedHash = record != null ? record.hash : dummyHash;
            byte[] candidateHash = pbkdf2(secretBytes, salt);
            try {
                boolean matches = MessageDigest.isEqual(candidateHash, expectedHash);
                if (record != null && matches) {
                    return new PublicKeys(
                            record.username, record.rsaPublicKeyB64, record.ecdsaPublicKeyB64);
                }
                return null;
            } finally {
                Arrays.fill(candidateHash, (byte) 0);
            }
        } finally {
            Arrays.fill(secretBytes, (byte) 0);
        }
    }

    public synchronized PublicKeys getPublicKeys(String username) {
        if (!isValidUsername(username)) {
            return null;
        }
        AccountRecord record = accounts.get(canonicalUsername(username));
        if (record == null) {
            return null;
        }
        return new PublicKeys(record.username, record.rsaPublicKeyB64, record.ecdsaPublicKeyB64);
    }

    public synchronized boolean replacePublicKeys(
            String username, String rsaPublicKeyB64, String ecdsaPublicKeyB64) throws IOException {
        if (!isValidUsername(username)
                || !isValidPublicKeyB64(rsaPublicKeyB64)
                || !isValidPublicKeyB64(ecdsaPublicKeyB64)) {
            return false;
        }
        String canonical = canonicalUsername(username);
        AccountRecord existing = accounts.get(canonical);
        if (existing == null) {
            return false;
        }
        accounts.put(canonical, new AccountRecord(
                existing.username,
                existing.salt,
                existing.hash,
                existing.createdAtMs,
                rsaPublicKeyB64,
                ecdsaPublicKeyB64));
        flushToDisk();
        return true;
    }

    public synchronized int size() {
        return accounts.size();
    }

    private void loadFromDisk() throws IOException {
        if (!Files.exists(storeFile)) {
            return;
        }
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(Files.newInputStream(storeFile)))) {
            int magic = in.readInt();
            int version = in.readInt();
            if (magic != FILE_MAGIC || version != FILE_VERSION) {
                throw new IOException("Unsupported account store header");
            }
            int count = in.readInt();
            if (count < 0 || count > 1_000_000) {
                throw new IOException("Invalid account count: " + count);
            }
            for (int i = 0; i < count; i++) {
                String username = in.readUTF();
                int saltLen = in.readInt();
                if (saltLen <= 0 || saltLen > 256) {
                    throw new IOException("Invalid salt length");
                }
                byte[] salt = in.readNBytes(saltLen);
                int hashLen = in.readInt();
                if (hashLen <= 0 || hashLen > 256) {
                    throw new IOException("Invalid hash length");
                }
                byte[] hash = in.readNBytes(hashLen);
                long createdAt = in.readLong();
                String rsaB64 = in.readUTF();
                String ecdsaB64 = in.readUTF();
                String canonical = canonicalUsername(username);
                accounts.put(canonical, new AccountRecord(
                        canonical, salt, hash, createdAt, rsaB64, ecdsaB64));
            }
        }
    }

    private void flushToDisk() throws IOException {
        if (storeFile == null) {
            return;
        }
        Path parent = storeFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = Files.createTempFile(parent != null ? parent : Path.of("."), "accounts-", ".tmp");
        try {
            try (DataOutputStream out = new DataOutputStream(
                    new BufferedOutputStream(Files.newOutputStream(tmp)))) {
                out.writeInt(FILE_MAGIC);
                out.writeInt(FILE_VERSION);
                out.writeInt(accounts.size());
                for (AccountRecord rec : accounts.values()) {
                    out.writeUTF(rec.username);
                    out.writeInt(rec.salt.length);
                    out.write(rec.salt);
                    out.writeInt(rec.hash.length);
                    out.write(rec.hash);
                    out.writeLong(rec.createdAtMs);
                    out.writeUTF(rec.rsaPublicKeyB64);
                    out.writeUTF(rec.ecdsaPublicKeyB64);
                }
                out.flush();
            }
            try {
                Files.move(tmp, storeFile,
                        StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, storeFile, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static byte[] pbkdf2(byte[] loginSecretBytes, byte[] salt) {
        // Convert raw secret bytes via ISO-8859-1 -> char[]? No: PBKDF2WithHmacSHA256 in SunJCE
        // encodes char[] as UTF-8, which would alter bytes >= 0x80. Hex-encoding or Base64-encoding
        // preserves all 256 bits losslessly across every JCE provider.
        char[] chars = toHexChars(loginSecretBytes);
        PBEKeySpec spec = new PBEKeySpec(chars, salt, SERVER_PBKDF2_ITERATIONS, HASH_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return skf.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable", e);
        } finally {
            spec.clearPassword();
            Arrays.fill(chars, '\0');
        }
    }

    private static char[] toHexChars(byte[] bytes) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return out;
    }

    // Keep StandardCharsets referenced only if needed; unused import avoided.
    static {
        // Ensure UTF-8 availability check at class load is unnecessary.
        assert StandardCharsets.UTF_8 != null;
    }
}
