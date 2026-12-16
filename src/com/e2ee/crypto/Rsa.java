package com.e2ee.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * RSA-OAEP 2048-bit (SHA-256, MGF1 SHA-256) key management and AES key wrapping.
 *
 * <p>Why RSA-OAEP: asymmetric encryption is size-limited and slow for message bodies, so each
 * envelope uses a fresh AES-256-GCM key wrapped per recipient with RSA-OAEP.
 *
 * <p>Honest JVM note: unlike WebCrypto's {@code extractable: false}, a JVM cannot mark in-memory
 * {@link PrivateKey} objects as hardware non-extractable. Private keys remain in memory only in
 * Phase J2 and will be stored encrypted on disk in Phase J4.
 */
public final class Rsa {

    public static final int KEY_BITS = 2048;
    public static final int MAX_KEY_BITS = 4096;
    public static final int MAX_SPKI_BYTES = 1024;
    public static final String CIPHER_TRANSFORMATION = "RSA/ECB/OAEPPadding";
    public static final OAEPParameterSpec OAEP_SPEC = new OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT);

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private Rsa() {
    }

    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(KEY_BITS, SECURE_RANDOM);
            return gen.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("RSA-2048 key generation unavailable", e);
        }
    }

    public static byte[] encodePublicKey(PublicKey publicKey) {
        if (publicKey == null) {
            throw new IllegalArgumentException("RSA public key must not be null");
        }
        return publicKey.getEncoded();
    }

    public static PublicKey decodePublicKey(byte[] spkiBytes) throws GeneralSecurityException {
        if (spkiBytes == null || spkiBytes.length == 0 || spkiBytes.length > MAX_SPKI_BYTES) {
            throw new GeneralSecurityException("Invalid RSA SPKI key length");
        }
        KeyFactory kf = KeyFactory.getInstance("RSA");
        PublicKey key = kf.generatePublic(new X509EncodedKeySpec(spkiBytes));
        if (!(key instanceof RSAPublicKey rsaKey)) {
            throw new GeneralSecurityException("Decoded key is not an RSA public key");
        }
        int bits = rsaKey.getModulus().bitLength();
        if (bits < KEY_BITS || bits > MAX_KEY_BITS) {
            throw new GeneralSecurityException("Unsupported RSA modulus size: " + bits);
        }
        return rsaKey;
    }

    /**
     * Wraps a 256-bit AES {@link SecretKey} for {@code recipientPublicKey} using RSA-OAEP SHA-256.
     */
    public static byte[] wrapKey(SecretKey aesKey, PublicKey recipientPublicKey)
            throws GeneralSecurityException {
        if (aesKey == null || recipientPublicKey == null) {
            throw new IllegalArgumentException("AES key and recipient RSA public key are required");
        }
        Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
        cipher.init(Cipher.WRAP_MODE, recipientPublicKey, OAEP_SPEC, SECURE_RANDOM);
        return cipher.wrap(aesKey);
    }

    /**
     * Unwraps an RSA-OAEP wrapped AES-256 key using {@code myPrivateKey}.
     */
    public static SecretKey unwrapKey(byte[] wrappedKey, PrivateKey myPrivateKey)
            throws GeneralSecurityException {
        if (wrappedKey == null || wrappedKey.length == 0 || wrappedKey.length > 512) {
            throw new GeneralSecurityException("Invalid wrapped key length");
        }
        if (myPrivateKey == null) {
            throw new IllegalArgumentException("RSA private key must not be null");
        }
        Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
        cipher.init(Cipher.UNWRAP_MODE, myPrivateKey, OAEP_SPEC);
        SecretKey aesKey = (SecretKey) cipher.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY);
        byte[] encoded = aesKey.getEncoded();
        try {
            if (encoded == null || encoded.length != Aes.AES_KEY_BYTES) {
                throw new GeneralSecurityException("Unwrapped key is not AES-256");
            }
        } finally {
            if (encoded != null) {
                Arrays.fill(encoded, (byte) 0);
            }
        }
        return aesKey;
    }
}
