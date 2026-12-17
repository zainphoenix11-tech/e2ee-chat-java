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

/**
 * Low-level AES-256-GCM encrypted record storage with atomic writes and AAD record-name binding.
 *
 * <p>Binding {@code recordName} as GCM Additional Authenticated Data prevents swapping encrypted
 * files across record types (for example, moving a history file over {@code vault-ok.dat}).
 */
public final class LocalVault {

    private static final int FILE_MAGIC = 0x45325631; // "E2V1"
    private static final SecureRandom RANDOM = new SecureRandom();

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

    private static void moveReplacing(Path src, Path dst) throws IOException {
        try {
            Files.move(src, dst, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
