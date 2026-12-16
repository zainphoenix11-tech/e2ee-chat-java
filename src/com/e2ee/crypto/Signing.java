package com.e2ee.crypto;

import com.e2ee.common.Envelope;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * ECDSA P-256 (SHA256withECDSA) envelope signing and verification.
 *
 * <p>Why ECDSA is paired with RSA-OAEP: anyone who holds a recipient's public RSA key can wrap a
 * message for them, so ECDSA signatures bind {@code from}, {@code ct}, {@code iv}, and
 * {@code wrappedKeys} to the sender's identity key and prevent sender spoofing or tampering.
 */
public final class Signing {

    public static final String CURVE_NAME = "secp256r1";
    public static final String SIGNATURE_ALGORITHM = "SHA256withECDSA";
    public static final int MAX_SPKI_BYTES = 256;
    public static final int MAX_SIG_BYTES = 128;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private Signing() {
    }

    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(new ECGenParameterSpec(CURVE_NAME), SECURE_RANDOM);
            return gen.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ECDSA P-256 key generation unavailable", e);
        }
    }

    public static byte[] encodePublicKey(PublicKey publicKey) {
        if (publicKey == null) {
            throw new IllegalArgumentException("ECDSA public key must not be null");
        }
        return publicKey.getEncoded();
    }

    public static PublicKey decodePublicKey(byte[] spkiBytes) throws GeneralSecurityException {
        if (spkiBytes == null || spkiBytes.length == 0 || spkiBytes.length > MAX_SPKI_BYTES) {
            throw new GeneralSecurityException("Invalid ECDSA SPKI key length");
        }
        KeyFactory kf = KeyFactory.getInstance("EC");
        PublicKey key = kf.generatePublic(new X509EncodedKeySpec(spkiBytes));
        if (!(key instanceof ECPublicKey ecKey)) {
            throw new GeneralSecurityException("Decoded key is not an EC public key");
        }
        if (ecKey.getParams() == null || ecKey.getParams().getOrder().bitLength() != 256) {
            throw new GeneralSecurityException("EC key is not 256-bit P-256");
        }
        return ecKey;
    }

    public static byte[] sign(byte[] data, PrivateKey privateKey) throws GeneralSecurityException {
        if (data == null || privateKey == null) {
            throw new IllegalArgumentException("Data and signing key must not be null");
        }
        Signature sig = Signature.getInstance(SIGNATURE_ALGORITHM);
        sig.initSign(privateKey, SECURE_RANDOM);
        sig.update(data);
        return sig.sign();
    }

    public static byte[] signEnvelope(Envelope envelope, PrivateKey privateKey)
            throws GeneralSecurityException {
        if (envelope == null) {
            throw new IllegalArgumentException("Envelope must not be null");
        }
        return sign(envelope.signatureInputBytes(), privateKey);
    }

    public static boolean verify(byte[] data, byte[] signature, PublicKey publicKey) {
        if (data == null
                || signature == null
                || signature.length == 0
                || signature.length > MAX_SIG_BYTES
                || publicKey == null) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance(SIGNATURE_ALGORITHM);
            verifier.initVerify(publicKey);
            verifier.update(data);
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public static boolean verifyEnvelope(Envelope envelope, PublicKey senderPublicKey) {
        if (envelope == null || senderPublicKey == null) {
            return false;
        }
        byte[] sig = envelope.getSig();
        if (sig.length == 0) {
            return false;
        }
        return verify(envelope.signatureInputBytes(), sig, senderPublicKey);
    }
}
