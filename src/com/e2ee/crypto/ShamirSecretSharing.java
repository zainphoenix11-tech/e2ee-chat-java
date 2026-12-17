package com.e2ee.crypto;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shamir's Secret Sharing over the prime finite field GF(2^521 - 1) using {@link BigInteger}.
 *
 * <p>A 1-byte length prefix precedes secrets of 1..64 bytes so leading zero bytes and exact length
 * are preserved. Because 65 bytes = 520 bits &lt; 521 bits, every encoded secret fits strictly
 * below p = 2^521 - 1.
 */
public final class ShamirSecretSharing {

    /** 13th Mersenne prime: p = 2^521 - 1. */
    public static final BigInteger PRIME = BigInteger.ONE.shiftLeft(521).subtract(BigInteger.ONE);
    public static final int MIN_THRESHOLD = 2;
    public static final int MAX_SHARES = 6;
    public static final int MAX_SECRET_BYTES = 64;

    private static final Pattern SHARE_PATTERN = Pattern.compile("^([1-6]):([0-9a-fA-F]+)$");
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private ShamirSecretSharing() {
    }

    /**
     * Splits {@code secret} (1..64 bytes) into {@code n} shares with threshold {@code k}
     * ({@code 2 <= k <= n <= 6}). Each share is formatted as {@code "index:hexvalue"}.
     */
    public static List<String> split(byte[] secret, int n, int k) {
        if (secret == null || secret.length == 0) {
            throw new IllegalArgumentException("Secret must not be empty");
        }
        if (secret.length > MAX_SECRET_BYTES) {
            throw new IllegalArgumentException(
                    "Secret must be at most " + MAX_SECRET_BYTES + " bytes");
        }
        if (k < MIN_THRESHOLD || n < k || n > MAX_SHARES) {
            throw new IllegalArgumentException(
                    "Parameters must satisfy " + MIN_THRESHOLD + " <= k <= n <= " + MAX_SHARES);
        }

        BigInteger secretScalar = encodeSecretToField(secret);
        BigInteger[] coeffs = new BigInteger[k];
        coeffs[0] = secretScalar;
        for (int i = 1; i < k; i++) {
            coeffs[i] = randomFieldElement();
        }

        List<String> shares = new ArrayList<>(n);
        try {
            for (int index = 1; index <= n; index++) {
                BigInteger y = evaluatePolynomial(coeffs, BigInteger.valueOf(index));
                shares.add(index + ":" + y.toString(16));
            }
            return List.copyOf(shares);
        } finally {
            Arrays.fill(coeffs, BigInteger.ZERO);
        }
    }

    /**
     * Reconstructs the secret from {@code shares} formatted as {@code "index:hexvalue"} using
     * Lagrange interpolation at {@code x = 0} over GF(2^521 - 1).
     */
    public static byte[] combine(List<String> shares) {
        if (shares == null || shares.size() < MIN_THRESHOLD) {
            throw new IllegalArgumentException(
                    "At least " + MIN_THRESHOLD + " shares are required to combine");
        }
        if (shares.size() > MAX_SHARES) {
            throw new IllegalArgumentException(
                    "At most " + MAX_SHARES + " shares are supported");
        }

        int m = shares.size();
        BigInteger[] xs = new BigInteger[m];
        BigInteger[] ys = new BigInteger[m];
        Set<Integer> seenIndices = new HashSet<>();

        for (int i = 0; i < m; i++) {
            String raw = shares.get(i);
            if (raw == null) {
                throw new IllegalArgumentException("Share must not be null");
            }
            Matcher matcher = SHARE_PATTERN.matcher(raw.trim());
            if (!matcher.matches()) {
                throw new IllegalArgumentException("Invalid share format; expected index:hexvalue");
            }
            int index = Integer.parseInt(matcher.group(1));
            if (!seenIndices.add(index)) {
                throw new IllegalArgumentException("Duplicate share index: " + index);
            }
            BigInteger y = new BigInteger(matcher.group(2), 16);
            if (y.signum() < 0 || y.compareTo(PRIME) >= 0) {
                throw new IllegalArgumentException("Share value out of field range");
            }
            xs[i] = BigInteger.valueOf(index);
            ys[i] = y;
        }

        BigInteger secretScalar = BigInteger.ZERO;
        for (int j = 0; j < m; j++) {
            BigInteger num = BigInteger.ONE;
            BigInteger den = BigInteger.ONE;
            for (int r = 0; r < m; r++) {
                if (r == j) {
                    continue;
                }
                // Numerator factor: (0 - x_r) mod p = (p - x_r)
                num = num.multiply(PRIME.subtract(xs[r])).mod(PRIME);
                // Denominator factor: (x_j - x_r) mod p
                BigInteger diff = xs[j].subtract(xs[r]).mod(PRIME);
                den = den.multiply(diff).mod(PRIME);
            }
            BigInteger lagrangeAtZero = num.multiply(den.modInverse(PRIME)).mod(PRIME);
            secretScalar = secretScalar.add(ys[j].multiply(lagrangeAtZero)).mod(PRIME);
        }

        return decodeFieldToSecret(secretScalar);
    }

    public static byte[] combine(String... shares) {
        if (shares == null) {
            throw new IllegalArgumentException("Shares must not be null");
        }
        return combine(Arrays.asList(shares));
    }

    public static boolean isValidShareFormat(String share) {
        if (share == null) {
            return false;
        }
        Matcher matcher = SHARE_PATTERN.matcher(share.trim());
        if (!matcher.matches()) {
            return false;
        }
        BigInteger y = new BigInteger(matcher.group(2), 16);
        return y.signum() >= 0 && y.compareTo(PRIME) < 0;
    }

    private static BigInteger encodeSecretToField(byte[] secret) {
        byte[] prefixed = new byte[1 + secret.length];
        try {
            prefixed[0] = (byte) secret.length;
            System.arraycopy(secret, 0, prefixed, 1, secret.length);
            return new BigInteger(1, prefixed);
        } finally {
            Arrays.fill(prefixed, (byte) 0);
        }
    }

    private static byte[] decodeFieldToSecret(BigInteger scalar) {
        byte[] raw = toUnsignedBytes(scalar);
        if (raw.length >= 2) {
            int declaredLen = raw[0] & 0xFF;
            if (declaredLen >= 1 && declaredLen <= MAX_SECRET_BYTES && raw.length == declaredLen + 1) {
                return Arrays.copyOfRange(raw, 1, raw.length);
            }
        }
        // Return raw field bytes when K-1 or tampered shares produce an unrelated element;
        // callers/AES-GCM will reject the invalid key length or authentication tag cleanly.
        return raw;
    }

    private static byte[] toUnsignedBytes(BigInteger value) {
        if (value.signum() == 0) {
            return new byte[] { 0 };
        }
        byte[] signed = value.toByteArray();
        if (signed.length > 1 && signed[0] == 0) {
            return Arrays.copyOfRange(signed, 1, signed.length);
        }
        return signed;
    }

    private static BigInteger evaluatePolynomial(BigInteger[] coeffs, BigInteger x) {
        BigInteger acc = BigInteger.ZERO;
        for (int i = coeffs.length - 1; i >= 0; i--) {
            acc = acc.multiply(x).add(coeffs[i]).mod(PRIME);
        }
        return acc;
    }

    private static BigInteger randomFieldElement() {
        byte[] buf = new byte[66];
        try {
            while (true) {
                SECURE_RANDOM.nextBytes(buf);
                // 521 bits fit in 66 bytes when the top byte keeps only its lowest bit.
                buf[0] &= 0x01;
                BigInteger candidate = new BigInteger(1, buf);
                if (candidate.compareTo(PRIME) < 0) {
                    return candidate;
                }
            }
        } finally {
            Arrays.fill(buf, (byte) 0);
        }
    }
}
