package com.e2ee.crypto;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Bounded FIFO replay cache remembering the last 2,000 verified envelope signatures.
 *
 * <p>Callers must verify an envelope's signature BEFORE calling {@link #markSeen(byte[])} so
 * unauthenticated frames cannot pollute or evict valid signatures from the cache.
 */
public final class ReplayCache {

    public static final int DEFAULT_CAPACITY = 2_000;

    private final int capacity;
    private final Deque<String> order = new ArrayDeque<>();
    private final Set<String> seen = new HashSet<>();

    public ReplayCache() {
        this(DEFAULT_CAPACITY);
    }

    public ReplayCache(int capacity) {
        if (capacity <= 0) {
            throw new IllegalArgumentException("ReplayCache capacity must be positive: " + capacity);
        }
        this.capacity = capacity;
    }

    /**
     * Records {@code signature} if unseen.
     *
     * @return {@code true} if the signature is new and was recorded; {@code false} if null, empty,
     *     or already seen (replay).
     */
    public synchronized boolean markSeen(byte[] signature) {
        if (signature == null || signature.length == 0) {
            return false;
        }
        String key = Base64.getEncoder().encodeToString(signature);
        if (seen.contains(key)) {
            return false;
        }
        while (order.size() >= capacity) {
            String evicted = order.removeFirst();
            seen.remove(evicted);
        }
        order.addLast(key);
        seen.add(key);
        return true;
    }

    public synchronized boolean contains(byte[] signature) {
        if (signature == null || signature.length == 0) {
            return false;
        }
        return seen.contains(Base64.getEncoder().encodeToString(signature));
    }

    public synchronized boolean remove(byte[] signature) {
        if (signature == null || signature.length == 0) {
            return false;
        }
        String key = Base64.getEncoder().encodeToString(signature);
        if (!seen.remove(key)) {
            return false;
        }
        order.remove(key);
        return true;
    }

    public synchronized int size() {
        return seen.size();
    }

    public synchronized void clear() {
        order.clear();
        seen.clear();
    }

    public synchronized List<byte[]> exportSignatures() {
        Base64.Decoder decoder = Base64.getDecoder();
        List<byte[]> out = new ArrayList<>(order.size());
        for (String b64 : order) {
            out.add(decoder.decode(b64));
        }
        return out;
    }

    public synchronized void restoreSignatures(List<byte[]> signatures) {
        clear();
        if (signatures == null) {
            return;
        }
        for (byte[] sig : signatures) {
            markSeen(sig);
        }
    }
}
