package com.e2ee.crypto;

import com.e2ee.common.Envelope;

import javax.crypto.SecretKey;
import javax.security.auth.DestroyFailedException;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;

/**
 * High-level hybrid envelope encryption, decryption, and signed {@code hello} key exchange.
 *
 * <p>Enforces the exact protocol order:
 * <ul>
 *   <li>Encrypt: fresh AES-256-GCM key + 12-byte IV -> ciphertext -> RSA-OAEP wrap per recipient
 *       -> ECDSA P-256 signature over fields 1-9.</li>
 *   <li>Open: verify ECDSA signature FIRST -> unwrap recipient's AES key -> AES-GCM decrypt.</li>
 * </ul>
 */
public final class EnvelopeCrypto {

    private static final byte HELLO_PAYLOAD_VERSION = 1;

    public record VerifiedHello(
            String displayName,
            PublicKey rsaPublicKey,
            PublicKey ecdsaPublicKey,
            byte[] rsaSpki,
            byte[] ecdsaSpki) {

        public VerifiedHello {
            rsaSpki = rsaSpki.clone();
            ecdsaSpki = ecdsaSpki.clone();
        }

        @Override
        public byte[] rsaSpki() {
            return rsaSpki.clone();
        }

        @Override
        public byte[] ecdsaSpki() {
            return ecdsaSpki.clone();
        }
    }

    private EnvelopeCrypto() {
    }

    /**
     * Builds a signed {@code hello} envelope announcing display name, RSA-OAEP public key, and
     * ECDSA P-256 public key in binary {@code ct} (no JSON).
     */
    public static Envelope buildHello(
            String roomId,
            String from,
            String displayName,
            PublicKey rsaPublicKey,
            PublicKey ecdsaPublicKey,
            PrivateKey signingPrivateKey,
            long ts) throws GeneralSecurityException {
        if (!Envelope.isValidRoomId(roomId) || !Envelope.isValidIdentifier(from)) {
            throw new IllegalArgumentException("Invalid roomId or from identifier");
        }
        String effectiveName = (displayName == null || displayName.isBlank()) ? from : displayName.trim();
        if (!Envelope.isValidIdentifier(effectiveName)) {
            throw new IllegalArgumentException("Invalid displayName");
        }
        byte[] rsaSpki = Rsa.encodePublicKey(rsaPublicKey);
        byte[] ecdsaSpki = Signing.encodePublicKey(ecdsaPublicKey);
        byte[] helloBytes = encodeHelloPayload(effectiveName, rsaSpki, ecdsaSpki);

        Envelope unsigned = new Envelope(
                Envelope.VERSION,
                "hello",
                roomId,
                from,
                ts,
                0L,
                new byte[0],
                helloBytes,
                Collections.emptyMap(),
                new byte[0],
                new byte[0]);
        byte[] sig = Signing.signEnvelope(unsigned, signingPrivateKey);
        return new Envelope(
                Envelope.VERSION,
                "hello",
                roomId,
                from,
                ts,
                0L,
                new byte[0],
                helloBytes,
                Collections.emptyMap(),
                sig,
                new byte[0]);
    }

    /**
     * Parses and verifies a {@code hello} envelope's self-signature against the announced ECDSA
     * public key. Returns {@code null} if malformed or if signature verification fails.
     */
    public static VerifiedHello parseAndVerifyHello(Envelope envelope) {
        if (envelope == null
                || envelope.getVersion() != Envelope.VERSION
                || !"hello".equals(envelope.getType())
                || envelope.getIv().length != 0
                || !envelope.getWrappedKeys().isEmpty()
                || envelope.getCt().length == 0
                || envelope.getSig().length == 0) {
            return null;
        }
        try {
            byte[] ct = envelope.getCt();
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(ct));
            byte payloadVersion = in.readByte();
            if (payloadVersion != HELLO_PAYLOAD_VERSION) {
                return null;
            }
            String displayName = in.readUTF();
            if (!Envelope.isValidIdentifier(displayName)) {
                return null;
            }
            int rsaLen = in.readInt();
            if (rsaLen <= 0 || rsaLen > Rsa.MAX_SPKI_BYTES || rsaLen > in.available()) {
                return null;
            }
            byte[] rsaSpki = in.readNBytes(rsaLen);

            int ecdsaLen = in.readInt();
            if (ecdsaLen <= 0 || ecdsaLen > Signing.MAX_SPKI_BYTES || ecdsaLen > in.available()) {
                return null;
            }
            byte[] ecdsaSpki = in.readNBytes(ecdsaLen);
            if (in.available() != 0) {
                return null;
            }

            PublicKey ecdsaPublicKey = Signing.decodePublicKey(ecdsaSpki);
            // Verify signature FIRST before trusting the announced RSA key.
            if (!Signing.verifyEnvelope(envelope, ecdsaPublicKey)) {
                return null;
            }
            PublicKey rsaPublicKey = Rsa.decodePublicKey(rsaSpki);
            return new VerifiedHello(displayName, rsaPublicKey, ecdsaPublicKey, rsaSpki, ecdsaSpki);
        } catch (IOException | GeneralSecurityException e) {
            return null;
        }
    }

    /**
     * Encrypts {@code plaintext} for {@code recipientRsaPublicKeys} using a fresh AES-256-GCM key
     * and signs the resulting envelope with {@code signingPrivateKey}.
     */
    public static Envelope encryptForRecipients(
            byte[] plaintext,
            String type,
            String roomId,
            String from,
            long ts,
            long expiresAt,
            Map<String, PublicKey> recipientRsaPublicKeys,
            PrivateKey signingPrivateKey) throws GeneralSecurityException {
        if ("hello".equals(type) || !Envelope.isValidType(type)) {
            throw new IllegalArgumentException("Invalid encrypted envelope type: " + type);
        }
        if (plaintext == null) {
            throw new IllegalArgumentException("Plaintext must not be null");
        }
        if (recipientRsaPublicKeys == null) {
            throw new IllegalArgumentException("Recipient key map must not be null");
        }
        if (signingPrivateKey == null) {
            throw new IllegalArgumentException("Signing private key must not be null");
        }

        SecretKey aesKey = Aes.generateKey();
        try {
            Aes.EncryptedData encrypted = Aes.encrypt(plaintext, aesKey);
            TreeMap<String, byte[]> wrappedKeys = new TreeMap<>();
            for (Map.Entry<String, PublicKey> entry : recipientRsaPublicKeys.entrySet()) {
                String recipientId = entry.getKey();
                PublicKey rsaPublicKey = entry.getValue();
                if (!Envelope.isValidIdentifier(recipientId) || rsaPublicKey == null) {
                    throw new IllegalArgumentException("Invalid recipient entry");
                }
                wrappedKeys.put(recipientId, Rsa.wrapKey(aesKey, rsaPublicKey));
            }

            Envelope unsigned = new Envelope(
                    Envelope.VERSION,
                    type,
                    roomId,
                    from,
                    ts,
                    expiresAt,
                    encrypted.iv(),
                    encrypted.ciphertext(),
                    wrappedKeys,
                    new byte[0],
                    new byte[0]);
            byte[] sig = Signing.signEnvelope(unsigned, signingPrivateKey);
            return new Envelope(
                    Envelope.VERSION,
                    type,
                    roomId,
                    from,
                    ts,
                    expiresAt,
                    encrypted.iv(),
                    encrypted.ciphertext(),
                    wrappedKeys,
                    sig,
                    new byte[0]);
        } finally {
            tryDestroy(aesKey);
        }
    }

    public static Envelope encryptTextForRecipients(
            String text,
            String roomId,
            String from,
            long ts,
            long expiresAt,
            Map<String, PublicKey> recipientRsaPublicKeys,
            PrivateKey signingPrivateKey) throws GeneralSecurityException {
        if (text == null) {
            throw new IllegalArgumentException("Message text must not be null");
        }
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        try {
            return encryptForRecipients(
                    utf8, "text", roomId, from, ts, expiresAt, recipientRsaPublicKeys, signingPrivateKey);
        } finally {
            Aes.zero(utf8);
        }
    }

    /**
     * Verifies the ECDSA signature FIRST, unwraps {@code recipientId}'s AES key with
     * {@code myRsaPrivateKey}, and decrypts {@code ct} with AES-256-GCM.
     */
    public static byte[] open(
            Envelope envelope,
            String recipientId,
            PrivateKey myRsaPrivateKey,
            PublicKey senderEcdsaPublicKey) throws GeneralSecurityException {
        if (envelope == null || recipientId == null || myRsaPrivateKey == null || senderEcdsaPublicKey == null) {
            throw new GeneralSecurityException("Missing parameter for envelope decryption");
        }
        if ("hello".equals(envelope.getType())) {
            throw new GeneralSecurityException("Hello envelopes cannot be opened as encrypted payloads");
        }
        // Signature MUST be verified before touching wrappedKeys, iv, or ct.
        if (!Signing.verifyEnvelope(envelope, senderEcdsaPublicKey)) {
            throw new GeneralSecurityException("Invalid envelope ECDSA signature");
        }
        byte[] wrappedKey = envelope.getWrappedKeys().get(recipientId);
        if (wrappedKey == null || wrappedKey.length == 0) {
            throw new GeneralSecurityException("No wrapped key for recipient: " + recipientId);
        }
        SecretKey aesKey = Rsa.unwrapKey(wrappedKey, myRsaPrivateKey);
        try {
            return Aes.decrypt(envelope.getCt(), aesKey, envelope.getIv());
        } finally {
            tryDestroy(aesKey);
        }
    }

    public static String openText(
            Envelope envelope,
            String recipientId,
            PrivateKey myRsaPrivateKey,
            PublicKey senderEcdsaPublicKey) throws GeneralSecurityException {
        byte[] plaintext = open(envelope, recipientId, myRsaPrivateKey, senderEcdsaPublicKey);
        try {
            return new String(plaintext, StandardCharsets.UTF_8);
        } finally {
            Aes.zero(plaintext);
        }
    }

    private static byte[] encodeHelloPayload(String displayName, byte[] rsaSpki, byte[] ecdsaSpki) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(baos);
            out.writeByte(HELLO_PAYLOAD_VERSION);
            out.writeUTF(displayName);
            out.writeInt(rsaSpki.length);
            out.write(rsaSpki);
            out.writeInt(ecdsaSpki.length);
            out.write(ecdsaSpki);
            out.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream failure", e);
        }
    }

    private static void tryDestroy(SecretKey key) {
        if (key != null && !key.isDestroyed()) {
            try {
                key.destroy();
            } catch (DestroyFailedException ignored) {
                // Standard SecretKeySpec in some JDK builds does not support destroy().
            }
        }
    }
}
