package com.e2ee.client.store;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;

/**
 * Client-side PBKDF2-HMAC-SHA256 key derivation for blind authentication and local vault encryption.
 *
 * <p>Domain separation:
 * <ul>
 *   <li>Server login secret = PBKDF2(password, "e2ee-auth:" + lowercase(username), 310,000).
 *       The real password never leaves the client.</li>
 *   <li>Local vault key = PBKDF2(password, "vault" || random 16-byte salt, 310,000), ensuring a
 *       compromised server login secret cannot decrypt local files.</li>
 * </ul>
 *
 * <p>Honest JVM note: unlike Web Crypto, a standard JVM cannot mark {@link SecretKey} objects as
 * non-extractable in RAM, so private identity keys are protected at rest inside an AES-256-GCM
 * encrypted vault file under the user's account directory.
 */
public final class AuthCrypto {

    public static final int PBKDF2_ITERATIONS = 310_000;
    public static final int KEY_BITS = 256;
    public static final int VAULT_SALT_BYTES = 16;
    public static final String LOGIN_SECRET_SALT_PREFIX = "e2ee-auth:";
    public static final String VAULT_DOMAIN_LABEL = "vault";

    private static final SecureRandom RANDOM = new SecureRandom();

    private AuthCrypto() {
    }

    /**
     * Derives the 32-byte Base64 {@code loginSecret} transmitted to the server during registration
     * and login. The plaintext {@code password} never leaves the client.
     */
    public static String deriveLoginSecret(char[] password, String username) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username must not be blank");
        }
        String canonical = username.trim().toLowerCase(Locale.ROOT);
        byte[] salt = (LOGIN_SECRET_SALT_PREFIX + canonical).getBytes(StandardCharsets.UTF_8);
        byte[] derived = pbkdf2(password, salt);
        try {
            return Base64.getEncoder().encodeToString(derived);
        } finally {
            Arrays.fill(derived, (byte) 0);
        }
    }

    public static byte[] createVaultSalt() {
        byte[] salt = new byte[VAULT_SALT_BYTES];
        RANDOM.nextBytes(salt);
        return salt;
    }

    /**
     * Derives the AES-256 local vault key using the UTF-8 {@code "vault"} domain label plus a
     * per-account random salt.
     */
    public static SecretKey deriveVaultKey(char[] password, byte[] randomSalt) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        if (randomSalt == null || randomSalt.length == 0) {
            throw new IllegalArgumentException("Vault salt must not be empty");
        }
        byte[] label = VAULT_DOMAIN_LABEL.getBytes(StandardCharsets.UTF_8);
        byte[] domainSalt = new byte[label.length + randomSalt.length];
        System.arraycopy(label, 0, domainSalt, 0, label.length);
        System.arraycopy(randomSalt, 0, domainSalt, label.length, randomSalt.length);
        byte[] derived = pbkdf2(password, domainSalt);
        try {
            return new SecretKeySpec(derived, "AES");
        } finally {
            Arrays.fill(derived, (byte) 0);
        }
    }

    private static byte[] pbkdf2(char[] password, byte[] salt) {
        PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, KEY_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return skf.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable", e);
        } finally {
            spec.clearPassword();
        }
    }
}
