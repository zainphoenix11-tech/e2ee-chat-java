package com.e2ee.crypto;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.DestroyFailedException;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/**
 * Shamir-protected Group Vault (Spec 3.6).
 *
 * <p>Encrypts plaintext with a fresh 256-bit AES-GCM key (binding a random 16-byte {@code vaultId}
 * as AAD so tampering with the header fails authentication) and splits the AES key into {@code N}
 * Shamir shares requiring {@code K} shares to unlock ({@code 2 <= K <= N <= 6}).
 */
public final class GroupVault {

    public static final int VAULT_ID_BYTES = 16;
    private static final int MIN_BLOB_BYTES = Aes.GCM_IV_BYTES + VAULT_ID_BYTES + Aes.GCM_TAG_BYTES;
    private static final byte KEY_SHARE_PAYLOAD_VERSION = 1;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public record CreatedVault(
            String vaultId,
            String vaultBlob,
            List<String> shares,
            int threshold,
            int total) {
    }

    public record KeySharePayload(
            String vaultId,
            int shareIndex,
            int threshold,
            int total,
            String share) {

        public KeySharePayload {
            if (vaultId == null || vaultId.isBlank() || vaultId.length() > 64) {
                throw new IllegalArgumentException("Invalid vaultId");
            }
            if (threshold < ShamirSecretSharing.MIN_THRESHOLD
                    || total < threshold
                    || total > ShamirSecretSharing.MAX_SHARES
                    || shareIndex < 1
                    || shareIndex > total) {
                throw new IllegalArgumentException("Invalid share threshold or index");
            }
            if (!ShamirSecretSharing.isValidShareFormat(share)) {
                throw new IllegalArgumentException("Invalid share format");
            }
            vaultId = vaultId.trim();
            share = share.trim();
        }

        public byte[] encode() {
            try {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                DataOutputStream out = new DataOutputStream(baos);
                out.writeByte(KEY_SHARE_PAYLOAD_VERSION);
                out.writeUTF(vaultId);
                out.writeInt(shareIndex);
                out.writeInt(threshold);
                out.writeInt(total);
                out.writeUTF(share);
                out.flush();
                return baos.toByteArray();
            } catch (IOException e) {
                throw new IllegalStateException("Unexpected ByteArrayOutputStream failure", e);
            }
        }

        public static KeySharePayload decode(byte[] bytes) throws IOException {
            if (bytes == null || bytes.length == 0 || bytes.length > 4096) {
                throw new IOException("Invalid key-share payload length");
            }
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes));
            byte version = in.readByte();
            if (version != KEY_SHARE_PAYLOAD_VERSION) {
                throw new IOException("Unsupported key-share payload version: " + version);
            }
            String vaultId = in.readUTF();
            int shareIndex = in.readInt();
            int threshold = in.readInt();
            int total = in.readInt();
            String share = in.readUTF();
            if (in.available() != 0) {
                throw new IOException("Trailing bytes in key-share payload");
            }
            try {
                return new KeySharePayload(vaultId, shareIndex, threshold, total, share);
            } catch (IllegalArgumentException e) {
                throw new IOException("Invalid key-share payload fields", e);
            }
        }
    }

    private GroupVault() {
    }

    /**
     * Encrypts {@code plaintext} with AES-256-GCM and splits the key into {@code n} Shamir shares
     * with threshold {@code k} ({@code 2 <= k <= n <= 6}).
     */
    public static CreatedVault createVault(String plaintext, int n, int k)
            throws GeneralSecurityException {
        if (plaintext == null) {
            throw new IllegalArgumentException("Vault plaintext must not be null");
        }
        byte[] vaultIdBytes = new byte[VAULT_ID_BYTES];
        SECURE_RANDOM.nextBytes(vaultIdBytes);
        String vaultId = toHex(vaultIdBytes);

        SecretKey aesKey = Aes.generateKey();
        byte[] rawKey = aesKey.getEncoded();
        byte[] plaintextBytes = plaintext.getBytes(StandardCharsets.UTF_8);
        try {
            byte[] iv = Aes.generateIv();
            Aes.EncryptedData encrypted = Aes.encrypt(plaintextBytes, aesKey, iv, vaultIdBytes);
            List<String> shares = ShamirSecretSharing.split(rawKey, n, k);

            byte[] ct = encrypted.ciphertext();
            byte[] packed = new byte[iv.length + vaultIdBytes.length + ct.length];
            System.arraycopy(iv, 0, packed, 0, iv.length);
            System.arraycopy(vaultIdBytes, 0, packed, iv.length, vaultIdBytes.length);
            System.arraycopy(ct, 0, packed, iv.length + vaultIdBytes.length, ct.length);

            return new CreatedVault(
                    vaultId,
                    Base64.getEncoder().encodeToString(packed),
                    shares,
                    k,
                    n);
        } finally {
            Aes.zero(rawKey);
            Aes.zero(plaintextBytes);
            tryDestroy(aesKey);
        }
    }

    /**
     * Reconstructs the AES-256-GCM key from {@code shares} and decrypts {@code vaultBlob}.
     * Returns {@code null} on any insufficient/wrong share set or tampered/malformed blob.
     */
    public static String openVault(String vaultBlob, List<String> shares) {
        if (vaultBlob == null || vaultBlob.isBlank() || shares == null) {
            return null;
        }
        byte[] packed;
        try {
            packed = Base64.getDecoder().decode(vaultBlob.trim());
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (packed.length < MIN_BLOB_BYTES) {
            return null;
        }

        byte[] iv = Arrays.copyOfRange(packed, 0, Aes.GCM_IV_BYTES);
        byte[] vaultIdBytes = Arrays.copyOfRange(
                packed, Aes.GCM_IV_BYTES, Aes.GCM_IV_BYTES + VAULT_ID_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(
                packed, Aes.GCM_IV_BYTES + VAULT_ID_BYTES, packed.length);

        byte[] recoveredKey = null;
        byte[] plaintextBytes = null;
        try {
            recoveredKey = ShamirSecretSharing.combine(shares);
            if (recoveredKey.length != Aes.AES_KEY_BYTES) {
                return null;
            }
            SecretKeySpec aesKey = new SecretKeySpec(recoveredKey, "AES");
            plaintextBytes = Aes.decrypt(ciphertext, aesKey, iv, vaultIdBytes);
            return new String(plaintextBytes, StandardCharsets.UTF_8);
        } catch (RuntimeException | GeneralSecurityException e) {
            return null;
        } finally {
            Aes.zero(recoveredKey);
            Aes.zero(plaintextBytes);
        }
    }

    public static String extractVaultId(String vaultBlob) {
        if (vaultBlob == null || vaultBlob.isBlank()) {
            return null;
        }
        try {
            byte[] packed = Base64.getDecoder().decode(vaultBlob.trim());
            if (packed.length < MIN_BLOB_BYTES) {
                return null;
            }
            return toHex(Arrays.copyOfRange(
                    packed, Aes.GCM_IV_BYTES, Aes.GCM_IV_BYTES + VAULT_ID_BYTES));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String toHex(byte[] bytes) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }

    private static void tryDestroy(SecretKey key) {
        if (key != null && !key.isDestroyed()) {
            try {
                key.destroy();
            } catch (DestroyFailedException ignored) {
                // SecretKeySpec in standard JDK providers does not support destroy().
            }
        }
    }
}
