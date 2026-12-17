package com.e2ee.server;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Login rate limiter enforcing:
 * <ul>
 *   <li>5 failed logins per (username, IP) -> 5-minute lockout</li>
 *   <li>20 failed logins per username per hour (across all IPs)</li>
 * </ul>
 * Uses an injectable clock for deterministic unit testing.
 */
public final class AuthRateLimiter {

    public static final int MAX_FAILURES_PER_USER_IP = 5;
    public static final long USER_IP_LOCK_MS = 5 * 60 * 1000L;
    public static final int MAX_FAILURES_PER_USER_HOUR = 20;
    public static final long USER_HOUR_WINDOW_MS = 60 * 60 * 1000L;

    public record Decision(boolean allowed, long retryAfterMs) {
    }

    private static final class UserIpState {
        int failures;
        long lockedUntilMs;
    }

    private final LongSupplier clock;
    private final Map<String, UserIpState> userIpStates = new HashMap<>();
    private final Map<String, Deque<Long>> hourlyFailuresByUser = new HashMap<>();

    public AuthRateLimiter() {
        this(System::currentTimeMillis);
    }

    public AuthRateLimiter(LongSupplier clock) {
        this.clock = clock == null ? System::currentTimeMillis : clock;
    }

    public synchronized Decision checkLoginAllowed(String username, String ip) {
        long now = clock.getAsLong();
        String canonicalUser = canonical(username);
        String userIpKey = userIpKey(canonicalUser, ip);

        long retryMs = 0L;

        UserIpState state = userIpStates.get(userIpKey);
        if (state != null && state.lockedUntilMs > 0L) {
            if (now < state.lockedUntilMs) {
                retryMs = Math.max(retryMs, state.lockedUntilMs - now);
            } else {
                userIpStates.remove(userIpKey);
            }
        }

        Deque<Long> hourly = hourlyFailuresByUser.get(canonicalUser);
        if (hourly != null) {
            pruneOlderThan(hourly, now - USER_HOUR_WINDOW_MS);
            if (hourly.isEmpty()) {
                hourlyFailuresByUser.remove(canonicalUser);
            } else if (hourly.size() >= MAX_FAILURES_PER_USER_HOUR) {
                long oldest = hourly.peekFirst();
                long waitMs = Math.max(1L, (oldest + USER_HOUR_WINDOW_MS) - now);
                retryMs = Math.max(retryMs, waitMs);
            }
        }

        return retryMs > 0L ? new Decision(false, retryMs) : new Decision(true, 0L);
    }

    public synchronized void recordLoginFailure(String username, String ip) {
        long now = clock.getAsLong();
        String canonicalUser = canonical(username);
        String userIpKey = userIpKey(canonicalUser, ip);

        UserIpState state = userIpStates.get(userIpKey);
        if (state != null && state.lockedUntilMs > 0L && now >= state.lockedUntilMs) {
            state = null;
        }
        if (state == null) {
            state = new UserIpState();
            userIpStates.put(userIpKey, state);
        }
        state.failures++;
        if (state.failures >= MAX_FAILURES_PER_USER_IP) {
            state.lockedUntilMs = now + USER_IP_LOCK_MS;
        }

        Deque<Long> hourly = hourlyFailuresByUser.computeIfAbsent(canonicalUser, k -> new ArrayDeque<>());
        pruneOlderThan(hourly, now - USER_HOUR_WINDOW_MS);
        hourly.addLast(now);
    }

    public synchronized void resetLoginFailures(String username, String ip) {
        userIpStates.remove(userIpKey(canonical(username), ip));
    }

    private static void pruneOlderThan(Deque<Long> queue, long cutoffExclusive) {
        while (!queue.isEmpty() && queue.peekFirst() <= cutoffExclusive) {
            queue.pollFirst();
        }
    }

    private static String canonical(String username) {
        return username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
    }

    private static String userIpKey(String canonicalUser, String ip) {
        return canonicalUser + "\0" + (ip == null ? "unknown" : ip);
    }
}
