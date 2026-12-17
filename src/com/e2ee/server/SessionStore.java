package com.e2ee.server;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * In-memory session token store hashing bearer tokens with SHA-256 so raw tokens are never
 * retained in server memory maps.
 */
public final class SessionStore {

    public static final int TOKEN_BYTES = 32;
    public static final long DEFAULT_TTL_MS = 12 * 60 * 60 * 1000L;

    public record SessionInfo(String username, long expiresAtMs) {
    }

    public record IssuedSession(String token, String username, long expiresAtMs) {
    }

    private final LongSupplier clock;
    private final long ttlMs;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, SessionInfo> sessions = new HashMap<>();

    public SessionStore() {
        this(System::currentTimeMillis, DEFAULT_TTL_MS);
    }

    public SessionStore(LongSupplier clock, long ttlMs) {
        this.clock = clock == null ? System::currentTimeMillis : clock;
        this.ttlMs = ttlMs;
    }

    public synchronized IssuedSession createSession(String username) {
        byte[] raw = new byte[TOKEN_BYTES];
        random.nextBytes(raw);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        String canonical = username.trim().toLowerCase(Locale.ROOT);
        long expiresAt = clock.getAsLong() + ttlMs;
        sessions.put(hashToken(token), new SessionInfo(canonical, expiresAt));
        return new IssuedSession(token, canonical, expiresAt);
    }

    public synchronized SessionInfo validateToken(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        String digest = hashToken(token);
        SessionInfo info = sessions.get(digest);
        if (info == null) {
            return null;
        }
        if (clock.getAsLong() >= info.expiresAtMs()) {
            sessions.remove(digest);
            return null;
        }
        return info;
    }

    public synchronized boolean revokeToken(String token) {
        if (token == null || token.isBlank()) {
            return false;
        }
        return sessions.remove(hashToken(token)) != null;
    }

    public synchronized int pruneExpired() {
        long now = clock.getAsLong();
        int removed = 0;
        Iterator<Map.Entry<String, SessionInfo>> it = sessions.entrySet().iterator();
        while (it.hasNext()) {
            if (now >= it.next().getValue().expiresAtMs()) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    private static String hashToken(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
