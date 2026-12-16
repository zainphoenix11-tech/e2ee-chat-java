package com.e2ee.crypto;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * AES-256-GCM authenticated symmetric encryption helpers.
 *
 * <p>Uses a fresh random 12-byte IV per message and a 128-bit authentication tag so any bit flip
 * in ciphertext or IV fails decryption.
 */
public final class Aes {

    public static final int AES_KEY_BITS = 256;
    public static final int AES_KEY_BYTES = 32;
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;
    public static final int GCM_TAG_BYTES = 16;
    public static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public record EncryptedData(byte[] iv, byte[] ciphertext) {
        public EncryptedData {
            iv = iv != null ? iv.clone() : new byte[0];
            ciphertext = ciphertext != null ? ciphertext.clone() : new byte[0];
        }

        @Override
        public byte[] iv() {
            return iv.clone();
        }

        @Override
        public byte[] ciphertext() {
            return ciphertext.clone();
        }
    }

    private Aes() {
    }

    public static SecretKey generateKey() {
        try {
            KeyGenerator gen = KeyGenerator.getInstance("AES");
            gen.init(AES_KEY_BITS, SECURE_RANDOM);
            return gen.generateKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256 key generation unavailable", e);
        }
    }

    public static byte[] generateIv() {
        byte[] iv = new byte[GCM_IV_BYTES];
        SECURE_RANDOM.nextBytes(iv);
        return iv;
    }

    public static EncryptedData encrypt(byte[] plaintext, SecretKey key)
            throws GeneralSecurityException {
        return encrypt(plaintext, key, generateIv(), null);
    }

    public static EncryptedData encrypt(byte[] plaintext, SecretKey key, byte[] iv, byte[] aad)
            throws GeneralSecurityException {
        if (plaintext == null) {
            throw new IllegalArgumentException("Plaintext must not be null");
        }
        if (key == null) {
            throw new IllegalArgumentException("AES key must not be null");
        }
        if (iv == null || iv.length != GCM_IV_BYTES) {
            throw new GeneralSecurityException("AES-GCM requires a 12-byte IV");
        }
        Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        byte[] ciphertext = cipher.doFinal(plaintext);
        return new EncryptedData(iv, ciphertext);
    }

    public static byte[] decrypt(byte[] ciphertext, SecretKey key, byte[] iv)
            throws GeneralSecurityException {
        return decrypt(ciphertext, key, iv, null);
    }

    public static byte[] decrypt(byte[] ciphertext, SecretKey key, byte[] iv, byte[] aad)
            throws GeneralSecurityException {
        if (key == null) {
            throw new IllegalArgumentException("AES key must not be null");
        }
        if (iv == null || iv.length != GCM_IV_BYTES) {
            throw new GeneralSecurityException("AES-GCM requires a 12-byte IV");
        }
        if (ciphertext == null || ciphertext.length < GCM_TAG_BYTES) {
            throw new GeneralSecurityException("Ciphertext shorter than GCM authentication tag");
        }
        Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        return cipher.doFinal(ciphertext);
    }

    public static void zero(byte[] secret) {
        if (secret != null) {
            Arrays.fill(secret, (byte) 0);
        }
    }
}
