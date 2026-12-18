package com.e2ee.common;

import com.e2ee.crypto.Aes;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Traffic padding helper enforcing fixed 8192-byte {@link Envelope} wire payloads and splitting
 * oversized plaintexts across multiple padded envelopes (Spec 3.5).
 *
 * <p>Because {@link Envelope#signatureInputBytes()} excludes {@code sig} and {@code pad},
 * {@link #padEnvelope(Envelope)} can append random {@code pad} bytes after ECDSA signing without
 * invalidating the signature. Room size is capped at 6 members so up to 6 RSA-2048 wrapped keys
 * always fit comfortably inside 8192 bytes alongside payload data.
 */
public final class PaddingHelper {

    public static final int FIXED_ENVELOPE_BYTES = 8192;
    public static final int MAX_FRAGMENT_COUNT = 2048;
    public static final int MAX_REASSEMBLED_BYTES = 256 * 1024;
    public static final int MAX_PENDING_FRAGMENTS = 64;
    public static final long FRAGMENT_TIMEOUT_MS = 60_000L;

    // 0xE2 0xEE 'P' is impossible in valid UTF-8 and never matches binary codec version byte 0x01.
    private static final byte[] FRAGMENT_MAGIC = {
        (byte) 0xE2, (byte) 0xEE, 'P', 'A', 'D', 'F', 'R', 0x01
    };
    private static final int FRAGMENT_HEADER_BYTES = FRAGMENT_MAGIC.length + 8 + 4 + 4 + 4;

    private static final int AES_IV_BYTES = 12;
    private static final int AES_TAG_BYTES = 16;
    private static final int RSA_WRAPPED_KEY_BYTES = 256;
    private static final int MAX_ECDSA_SIG_BYTES = 74;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public record Fragment(long fragmentId, int seq, int total, byte[] data) {
        public Fragment {
            if (total < 1 || total > MAX_FRAGMENT_COUNT) {
                throw new IllegalArgumentException("Invalid fragment total: " + total);
            }
            if (seq < 0 || seq >= total) {
                throw new IllegalArgumentException("Invalid fragment sequence: " + seq);
            }
            data = data == null ? new byte[0] : data.clone();
        }

        @Override
        public byte[] data() {
            return data.clone();
        }
    }

    public enum ReassemblyStatus {
        BUFFERED,
        DUPLICATE,
        COMPLETE,
        INVALID
    }

    public record ReassemblyResult(
            ReassemblyStatus status,
            int received,
            int total,
            byte[] assembledBytes) {
    }

    private PaddingHelper() {
    }

    /**
     * Returns the payload byte length of {@code envelope} excluding any existing {@code pad} bytes
     * (while still counting the 4-byte length prefix for {@code pad}).
     */
    public static int unpaddedPayloadLength(Envelope envelope) {
        if (envelope == null) {
            throw new IllegalArgumentException("Envelope must not be null");
        }
        return envelope.toPayload().length - envelope.getPad().length;
    }

    /**
     * Pads a signed {@link Envelope} with cryptographically random bytes in {@code pad} so its
     * serialized {@link Envelope#toPayload()} length equals {@value #FIXED_ENVELOPE_BYTES} bytes.
     */
    public static Envelope padEnvelope(Envelope envelope) {
        int baseLen = unpaddedPayloadLength(envelope);
        int padLen = FIXED_ENVELOPE_BYTES - baseLen;
        if (padLen < 0) {
            throw new IllegalArgumentException(
                    "Envelope exceeds fixed " + FIXED_ENVELOPE_BYTES + "-byte size ("
                            + baseLen + " bytes); split payload before padding");
        }
        byte[] pad = new byte[padLen];
        if (padLen > 0) {
            SECURE_RANDOM.nextBytes(pad);
        }
        return new Envelope(
                envelope.getVersion(),
                envelope.getType(),
                envelope.getRoomId(),
                envelope.getFrom(),
                envelope.getTs(),
                envelope.getExpiresAt(),
                envelope.getIv(),
                envelope.getCt(),
                envelope.getWrappedKeys(),
                envelope.getSig(),
                pad);
    }

    /**
     * Computes the conservative maximum plaintext byte length that fits inside one
     * {@value #FIXED_ENVELOPE_BYTES}-byte encrypted envelope for the given metadata and recipients.
     */
    public static int maxPlaintextBytes(
            String type, String roomId, String from, Collection<String> recipientIds) {
        if (!Envelope.isValidType(type)
                || !Envelope.isValidRoomId(roomId)
                || !Envelope.isValidIdentifier(from)) {
            throw new IllegalArgumentException("Invalid envelope metadata");
        }
        int overhead = 0;
        overhead += 1; // FrameIO.FRAME_ENVELOPE
        overhead += 1; // version
        overhead += utfWireBytes(type);
        overhead += utfWireBytes(roomId);
        overhead += utfWireBytes(from);
        overhead += 8; // ts
        overhead += 8; // expiresAt
        overhead += 4 + AES_IV_BYTES; // iv
        overhead += 4 + AES_TAG_BYTES; // ct length prefix + GCM tag
        overhead += 4; // wrappedKeys count
        if (recipientIds != null) {
            Set<String> unique = new LinkedHashSet<>(recipientIds);
            for (String recipientId : unique) {
                if (recipientId != null) {
                    overhead += utfWireBytes(recipientId) + 4 + RSA_WRAPPED_KEY_BYTES;
                }
            }
        }
        overhead += 4 + MAX_ECDSA_SIG_BYTES; // sig
        overhead += 4; // pad length prefix
        return Math.max(0, FIXED_ENVELOPE_BYTES - overhead);
    }

    /**
     * Splits {@code plaintext} into binary fragments if it exceeds {@code maxPlaintextBytes} (or
     * starts with the internal fragment magic header). Small plaintexts are returned unchanged as a
     * single element so short padded frames remain wire-compatible without extra header overhead.
     */
    public static List<byte[]> splitPlaintextIfNeeded(byte[] plaintext, int maxPlaintextBytes) {
        if (plaintext == null) {
            throw new IllegalArgumentException("Plaintext must not be null");
        }
        if (maxPlaintextBytes <= FRAGMENT_HEADER_BYTES) {
            throw new IllegalArgumentException(
                    "Frame plaintext budget too small for fragment header: " + maxPlaintextBytes);
        }
        if (plaintext.length <= maxPlaintextBytes && !hasFragmentMagic(plaintext)) {
            return List.of(plaintext.clone());
        }
        int maxSlice = maxPlaintextBytes - FRAGMENT_HEADER_BYTES;
        int total = Math.max(1, (plaintext.length + maxSlice - 1) / maxSlice);
        if (total > MAX_FRAGMENT_COUNT) {
            throw new IllegalArgumentException(
                    "Payload requires too many fragments: " + total + " > " + MAX_FRAGMENT_COUNT);
        }
        long fragmentId = SECURE_RANDOM.nextLong();
        List<byte[]> slices = new ArrayList<>(total);
        for (int seq = 0; seq < total; seq++) {
            int start = seq * maxSlice;
            int end = Math.min(start + maxSlice, plaintext.length);
            byte[] part = Arrays.copyOfRange(plaintext, start, end);
            try {
                slices.add(encodeFragment(new Fragment(fragmentId, seq, total, part)));
            } finally {
                Aes.zero(part);
            }
        }
        return List.copyOf(slices);
    }

    public static boolean hasFragmentMagic(byte[] bytes) {
        if (bytes == null || bytes.length < FRAGMENT_MAGIC.length) {
            return false;
        }
        for (int i = 0; i < FRAGMENT_MAGIC.length; i++) {
            if (bytes[i] != FRAGMENT_MAGIC[i]) {
                return false;
            }
        }
        return true;
    }

    public static byte[] encodeFragment(Fragment fragment) {
        if (fragment == null) {
            throw new IllegalArgumentException("Fragment must not be null");
        }
        byte[] data = fragment.data();
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(FRAGMENT_HEADER_BYTES + data.length);
            DataOutputStream out = new DataOutputStream(baos);
            out.write(FRAGMENT_MAGIC);
            out.writeLong(fragment.fragmentId());
            out.writeInt(fragment.seq());
            out.writeInt(fragment.total());
            out.writeInt(data.length);
            out.write(data);
            out.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream failure", e);
        } finally {
            Aes.zero(data);
        }
    }

    public static Fragment decodeFragmentOrNull(byte[] bytes) {
        if (!hasFragmentMagic(bytes) || bytes.length < FRAGMENT_HEADER_BYTES) {
            return null;
        }
        try {
            DataInputStream in = new DataInputStream(
                    new ByteArrayInputStream(bytes, FRAGMENT_MAGIC.length, bytes.length - FRAGMENT_MAGIC.length));
            long fragmentId = in.readLong();
            int seq = in.readInt();
            int total = in.readInt();
            if (total < 1 || total > MAX_FRAGMENT_COUNT || seq < 0 || seq >= total) {
                return null;
            }
            int dataLen = in.readInt();
            if (dataLen < 0 || dataLen > FIXED_ENVELOPE_BYTES || dataLen != in.available()) {
                return null;
            }
            byte[] data = in.readNBytes(dataLen);
            return new Fragment(fragmentId, seq, total, data);
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    private static int utfWireBytes(String s) {
        int utfLen = 0;
        for (int i = 0; i < s.length(); i++) {
            int c = s.charAt(i);
            if (c >= 0x0001 && c <= 0x007F) {
                utfLen += 1;
            } else if (c > 0x07FF) {
                utfLen += 3;
            } else {
                utfLen += 2;
            }
        }
        return 2 + utfLen;
    }

    /**
     * Bounded, timeout-pruned reassembler for split plaintext fragments inside decrypted envelopes.
     */
    public static final class FragmentReassembler {

        private static final class PendingAssembly {
            final int total;
            final long createdAtMs;
            final Map<Integer, byte[]> parts = new HashMap<>();
            int accumulatedBytes;

            PendingAssembly(int total, long createdAtMs) {
                this.total = total;
                this.createdAtMs = createdAtMs;
            }

            void wipe() {
                for (byte[] part : parts.values()) {
                    Aes.zero(part);
                }
                parts.clear();
            }
        }

        private final long timeoutMs;
        private final Map<String, PendingAssembly> pending = new HashMap<>();

        public FragmentReassembler() {
            this(FRAGMENT_TIMEOUT_MS);
        }

        public FragmentReassembler(long timeoutMs) {
            this.timeoutMs = timeoutMs <= 0L ? FRAGMENT_TIMEOUT_MS : timeoutMs;
        }

        public synchronized ReassemblyResult ingest(
                String roomId, String from, String type, Fragment fragment, long nowMs) {
            pruneExpiredLocked(nowMs);
            if (roomId == null || from == null || type == null || fragment == null) {
                return new ReassemblyResult(ReassemblyStatus.INVALID, 0, 0, null);
            }
            String key = roomId + "\0" + from + "\0" + type + "\0" + fragment.fragmentId();
            PendingAssembly assembly = pending.get(key);
            if (assembly != null) {
                if (assembly.total != fragment.total()) {
                    assembly.wipe();
                    pending.remove(key);
                    return new ReassemblyResult(ReassemblyStatus.INVALID, 0, 0, null);
                }
                if (assembly.parts.containsKey(fragment.seq())) {
                    return new ReassemblyResult(
                            ReassemblyStatus.DUPLICATE, assembly.parts.size(), assembly.total, null);
                }
            } else {
                if (pending.size() >= MAX_PENDING_FRAGMENTS) {
                    evictOldestLocked();
                }
                assembly = new PendingAssembly(fragment.total(), nowMs);
                pending.put(key, assembly);
            }

            byte[] data = fragment.data();
            if (assembly.accumulatedBytes + data.length > MAX_REASSEMBLED_BYTES) {
                Aes.zero(data);
                assembly.wipe();
                pending.remove(key);
                return new ReassemblyResult(ReassemblyStatus.INVALID, 0, 0, null);
            }
            assembly.parts.put(fragment.seq(), data);
            assembly.accumulatedBytes += data.length;

            if (assembly.parts.size() < assembly.total) {
                return new ReassemblyResult(
                        ReassemblyStatus.BUFFERED, assembly.parts.size(), assembly.total, null);
            }

            pending.remove(key);
            byte[] assembled = new byte[assembly.accumulatedBytes];
            int offset = 0;
            try {
                for (int i = 0; i < assembly.total; i++) {
                    byte[] part = assembly.parts.get(i);
                    if (part == null) {
                        Aes.zero(assembled);
                        return new ReassemblyResult(ReassemblyStatus.INVALID, 0, 0, null);
                    }
                    System.arraycopy(part, 0, assembled, offset, part.length);
                    offset += part.length;
                }
                return new ReassemblyResult(
                        ReassemblyStatus.COMPLETE, assembly.total, assembly.total, assembled);
            } finally {
                assembly.wipe();
            }
        }

        public synchronized int getPendingCount() {
            return pending.size();
        }

        public synchronized void clear() {
            for (PendingAssembly assembly : pending.values()) {
                assembly.wipe();
            }
            pending.clear();
        }

        private void pruneExpiredLocked(long nowMs) {
            Iterator<Map.Entry<String, PendingAssembly>> it = pending.entrySet().iterator();
            while (it.hasNext()) {
                PendingAssembly assembly = it.next().getValue();
                if (nowMs - assembly.createdAtMs >= timeoutMs) {
                    assembly.wipe();
                    it.remove();
                }
            }
        }

        private void evictOldestLocked() {
            String oldestKey = null;
            long oldestTs = Long.MAX_VALUE;
            for (Map.Entry<String, PendingAssembly> entry : pending.entrySet()) {
                if (entry.getValue().createdAtMs < oldestTs) {
                    oldestTs = entry.getValue().createdAtMs;
                    oldestKey = entry.getKey();
                }
            }
            if (oldestKey != null) {
                PendingAssembly removed = pending.remove(oldestKey);
                if (removed != null) {
                    removed.wipe();
                }
            }
        }
    }
}
