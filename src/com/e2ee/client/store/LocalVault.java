package com.e2ee.client.store;

import com.e2ee.crypto.Aes;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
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
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Comparator;
import java.util.stream.Stream;

/**
 * Low-level AES-256-GCM encrypted record storage with atomic writes and AAD record-name binding.
 *
 * <p>Binding {@code recordName} as GCM Additional Authenticated Data prevents swapping encrypted
 * files across record types (for example, moving a history file over {@code vault-ok.dat}).
 */
public final class LocalVault {

    private static final int FILE_MAGIC = 0x45325631; // "E2V1"
    private static final int DURESS_MAGIC = 0x45324431; // "E2D1"
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * Salted PBKDF2-HMAC-SHA256 hash record for local duress detection.
     * Only the salt, iteration count, and derived hash are stored (never the duress password).
     */
    public record DuressRecord(int iterations, byte[] salt, byte[] hash) {
        public DuressRecord {
            if (iterations <= 0) {
                throw new IllegalArgumentException("Iterations must be positive");
            }
            if (salt == null || salt.length != AuthCrypto.DURESS_SALT_BYTES) {
                throw new IllegalArgumentException("Invalid duress salt length");
            }
            if (hash == null || hash.length != AuthCrypto.DURESS_HASH_BYTES) {
                throw new IllegalArgumentException("Invalid duress hash length");
            }
            salt = salt.clone();
            hash = hash.clone();
        }

        @Override
        public byte[] salt() {
            return salt.clone();
        }

        @Override
        public byte[] hash() {
            return hash.clone();
        }
    }

    public static final class WrongVaultPasswordException extends IOException {
        private static final long serialVersionUID = 1L;

        public WrongVaultPasswordException(String message) {
            super(message);
        }
    }

    private LocalVault() {
    }

    public static void writeRawAtomic(Path file, byte[] data) throws IOException {
        Path parent = file.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = Files.createTempFile(parent != null ? parent : Path.of("."), "vault-", ".tmp");
        try {
            Files.write(tmp, data);
            moveReplacing(tmp, file);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    public static void writeEncryptedRecord(
            Path file, SecretKey vaultKey, String recordName, byte[] plaintext)
            throws IOException, GeneralSecurityException {
        byte[] iv = new byte[Aes.GCM_IV_BYTES];
        RANDOM.nextBytes(iv);
        Cipher cipher = Cipher.getInstance(Aes.CIPHER_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, vaultKey, new GCMParameterSpec(Aes.GCM_TAG_BITS, iv));
        cipher.updateAAD(recordName.getBytes(StandardCharsets.UTF_8));
        byte[] ct = cipher.doFinal(plaintext);

        Path parent = file.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = Files.createTempFile(parent != null ? parent : Path.of("."), "rec-", ".tmp");
        try {
            try (DataOutputStream out = new DataOutputStream(
                    new BufferedOutputStream(Files.newOutputStream(tmp)))) {
                out.writeInt(FILE_MAGIC);
                out.writeInt(iv.length);
                out.write(iv);
                out.writeInt(ct.length);
                out.write(ct);
                out.flush();
            }
            moveReplacing(tmp, file);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    public static byte[] readEncryptedRecord(Path file, SecretKey vaultKey, String recordName)
            throws IOException, GeneralSecurityException {
        byte[] iv;
        byte[] ct;
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(Files.newInputStream(file)))) {
            int magic = in.readInt();
            if (magic != FILE_MAGIC) {
                throw new IOException("Invalid encrypted vault record header");
            }
            int ivLen = in.readInt();
            if (ivLen != Aes.GCM_IV_BYTES) {
                throw new IOException("Invalid vault IV length");
            }
            iv = in.readNBytes(ivLen);
            int ctLen = in.readInt();
            if (ctLen <= 0 || ctLen > 16 * 1024 * 1024) {
                throw new IOException("Invalid vault ciphertext length");
            }
            ct = in.readNBytes(ctLen);
            if (ct.length != ctLen) {
                throw new IOException("Truncated vault record");
            }
        }

        Cipher cipher = Cipher.getInstance(Aes.CIPHER_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, vaultKey, new GCMParameterSpec(Aes.GCM_TAG_BITS, iv));
        cipher.updateAAD(recordName.getBytes(StandardCharsets.UTF_8));
        try {
            return cipher.doFinal(ct);
        } catch (AEADBadTagException e) {
            throw new WrongVaultPasswordException("Incorrect local vault password or tampered data");
        }
    }

    public static void writeDuressRecord(Path file, DuressRecord record) throws IOException {
        if (record == null) {
            throw new IllegalArgumentException("DuressRecord must not be null");
        }
        Path parent = file.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        byte[] salt = record.salt();
        byte[] hash = record.hash();
        Path tmp = Files.createTempFile(parent != null ? parent : Path.of("."), "dur-", ".tmp");
        try {
            try (DataOutputStream out = new DataOutputStream(
                    new BufferedOutputStream(Files.newOutputStream(tmp)))) {
                out.writeInt(DURESS_MAGIC);
                out.writeInt(record.iterations());
                out.writeInt(salt.length);
                out.write(salt);
                out.writeInt(hash.length);
                out.write(hash);
                out.flush();
            }
            moveReplacing(tmp, file);
        } finally {
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(hash, (byte) 0);
            Files.deleteIfExists(tmp);
        }
    }

    public static DuressRecord readDuressRecord(Path file) {
        if (file == null || !Files.exists(file)) {
            return null;
        }
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(Files.newInputStream(file)))) {
            int magic = in.readInt();
            if (magic != DURESS_MAGIC) {
                return null;
            }
            int iterations = in.readInt();
            int saltLen = in.readInt();
            if (saltLen != AuthCrypto.DURESS_SALT_BYTES) {
                return null;
            }
            byte[] salt = in.readNBytes(saltLen);
            int hashLen = in.readInt();
            if (hashLen != AuthCrypto.DURESS_HASH_BYTES) {
                return null;
            }
            byte[] hash = in.readNBytes(hashLen);
            if (salt.length != saltLen || hash.length != hashLen) {
                return null;
            }
            return new DuressRecord(iterations, salt, hash);
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Panic wipe helper that deletes an account directory and all nested files/subdirectories.
     */
    public static void deleteDirectoryRecursively(Path dir) throws IOException {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            for (Path path : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    private static void moveReplacing(Path src, Path dst) throws IOException {
        try {
            Files.move(src, dst, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
