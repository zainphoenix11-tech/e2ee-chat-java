package com.e2ee.crypto;

import java.awt.Color;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.Base64;
import java.util.List;
import java.util.Objects;

/**
 * Deterministic safety fingerprint for out-of-band MITM verification (Spec 3.3).
 *
 * <p>Both participants canonically sort {@code Base64(rsaSpki) + "|" + Base64(ecdsaSpki)} so Alice
 * and Bob always hash the exact same byte sequence regardless of who initiates. From the SHA-256
 * digest:
 * <ul>
 *   <li>Bytes 0..7 (64 bits): 16 uppercase hex characters split into 4 groups of 4.</li>
 *   <li>Bytes 8..13 (6 bytes): 6 colors from a fixed 16-color palette (4 bits each).</li>
 *   <li>Bytes 14..19 (6 bytes): 6 words from a fixed 64-word list (6 bits each, no emoji).</li>
 * </ul>
 */
public final class Fingerprint {

    public static final List<Color> COLOR_PALETTE = List.of(
            new Color(0xEF, 0x44, 0x44), // red
            new Color(0xF9, 0x73, 0x16), // orange
            new Color(0xF5, 0x9E, 0x0B), // amber
            new Color(0xEA, 0xB3, 0x08), // yellow
            new Color(0x84, 0xCC, 0x16), // lime
            new Color(0x22, 0xC5, 0x5E), // green
            new Color(0x10, 0xB9, 0x81), // emerald
            new Color(0x14, 0xB8, 0xA6), // teal
            new Color(0x06, 0xB6, 0xD4), // cyan
            new Color(0x0E, 0xA5, 0xE9), // sky
            new Color(0x3B, 0x82, 0xF6), // blue
            new Color(0x63, 0x66, 0xF1), // indigo
            new Color(0x8B, 0x5C, 0xF6), // violet
            new Color(0xA8, 0x55, 0xF7), // purple
            new Color(0xEC, 0x48, 0x99), // pink
            new Color(0xF4, 0x3F, 0x5E)  // rose
    );

    public static final List<String> WORD_LIST = List.of(
            "anchor", "apple", "arrow", "atlas", "badge", "bamboo", "beacon", "birch",
            "blade", "bloom", "breeze", "bridge", "brook", "cabin", "cactus", "canyon",
            "cedar", "chalk", "cinder", "cloud", "clover", "cobalt", "comet", "coral",
            "crane", "creek", "crown", "crystal", "delta", "drift", "eagle", "ember",
            "falcon", "fern", "flint", "forest", "frost", "galaxy", "garden", "glacier",
            "granite", "harbor", "hazel", "horizon", "indigo", "island", "jasper", "juniper",
            "kestrel", "lagoon", "lantern", "laurel", "lemon", "linden", "lotus", "magnet",
            "maple", "meadow", "meteor", "mirror", "nebula", "nectar", "nickel", "north"
    );

    private static final char[] HEX_UPPER = "0123456789ABCDEF".toCharArray();

    private final String hex;
    private final List<String> groups;
    private final List<Color> colors;
    private final List<String> words;

    private Fingerprint(String hex, List<String> groups, List<Color> colors, List<String> words) {
        this.hex = hex;
        this.groups = List.copyOf(groups);
        this.colors = List.copyOf(colors);
        this.words = List.copyOf(words);
    }

    public static Fingerprint compute(
            byte[] rsaSpkiA, byte[] ecdsaSpkiA, byte[] rsaSpkiB, byte[] ecdsaSpkiB) {
        if (rsaSpkiA == null || rsaSpkiA.length == 0
                || ecdsaSpkiA == null || ecdsaSpkiA.length == 0
                || rsaSpkiB == null || rsaSpkiB.length == 0
                || ecdsaSpkiB == null || ecdsaSpkiB.length == 0) {
            throw new IllegalArgumentException("Public key SPKI bytes must not be null or empty");
        }

        String serializedA = serializeUserKeys(rsaSpkiA, ecdsaSpkiA);
        String serializedB = serializeUserKeys(rsaSpkiB, ecdsaSpkiB);

        // Lexicographical code-unit comparison ensures both parties hash keys in identical order.
        String canonicalInput = serializedA.compareTo(serializedB) <= 0
                ? serializedA + "|" + serializedB
                : serializedB + "|" + serializedA;

        byte[] digest = sha256(canonicalInput.getBytes(StandardCharsets.UTF_8));

        char[] hexChars = new char[16];
        for (int i = 0; i < 8; i++) {
            int b = digest[i] & 0xFF;
            hexChars[i * 2] = HEX_UPPER[b >>> 4];
            hexChars[i * 2 + 1] = HEX_UPPER[b & 0x0F];
        }
        String hex = new String(hexChars);
        List<String> groups = List.of(
                hex.substring(0, 4),
                hex.substring(4, 8),
                hex.substring(8, 12),
                hex.substring(12, 16));

        List<Color> colors = List.of(
                COLOR_PALETTE.get(digest[8] & 0x0F),
                COLOR_PALETTE.get(digest[9] & 0x0F),
                COLOR_PALETTE.get(digest[10] & 0x0F),
                COLOR_PALETTE.get(digest[11] & 0x0F),
                COLOR_PALETTE.get(digest[12] & 0x0F),
                COLOR_PALETTE.get(digest[13] & 0x0F));

        List<String> words = List.of(
                WORD_LIST.get(digest[14] & 0x3F),
                WORD_LIST.get(digest[15] & 0x3F),
                WORD_LIST.get(digest[16] & 0x3F),
                WORD_LIST.get(digest[17] & 0x3F),
                WORD_LIST.get(digest[18] & 0x3F),
                WORD_LIST.get(digest[19] & 0x3F));

        return new Fingerprint(hex, groups, colors, words);
    }

    public static Fingerprint compute(
            PublicKey rsaA, PublicKey ecdsaA, PublicKey rsaB, PublicKey ecdsaB) {
        if (rsaA == null || ecdsaA == null || rsaB == null || ecdsaB == null) {
            throw new IllegalArgumentException("Public keys must not be null");
        }
        return compute(rsaA.getEncoded(), ecdsaA.getEncoded(), rsaB.getEncoded(), ecdsaB.getEncoded());
    }

    public static Fingerprint compute(KeyPair myRsa, KeyPair myEcdsa, Keybook.PeerKeys peer) {
        if (myRsa == null || myEcdsa == null || peer == null) {
            throw new IllegalArgumentException("Key pairs and peer must not be null");
        }
        return compute(
                myRsa.getPublic().getEncoded(),
                myEcdsa.getPublic().getEncoded(),
                peer.rsaSpki(),
                peer.ecdsaSpki());
    }

    private static String serializeUserKeys(byte[] rsaSpki, byte[] ecdsaSpki) {
        Base64.Encoder encoder = Base64.getEncoder();
        return encoder.encodeToString(rsaSpki) + "|" + encoder.encodeToString(ecdsaSpki);
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in JDK", e);
        }
    }

    public String hex() {
        return hex;
    }

    public List<String> groups() {
        return groups;
    }

    public List<Color> colors() {
        return colors;
    }

    public List<String> words() {
        return words;
    }

    public String formattedHex() {
        return String.join(" ", groups);
    }

    public String formattedWords() {
        return String.join(" ", words);
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Fingerprint other && hex.equals(other.hex);
    }

    @Override
    public int hashCode() {
        return Objects.hash(hex);
    }

    @Override
    public String toString() {
        return formattedHex() + " [" + formattedWords() + "]";
    }
}
