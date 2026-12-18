package com.e2ee.common;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Binary wire envelope (payload type 0x02).
 *
 * <p>Fields appear in exact DataOutputStream order:
 * version (byte 1), type, roomId, from, ts, expiresAt, iv, ct, wrappedKeys (sorted by userId),
 * sig, pad. The blind relay parses only the routing header (through {@code from}) and forwards
 * the original frame bytes unchanged.
 */
public final class Envelope {

    public static final byte VERSION = 1;
    public static final int MAX_ID_LENGTH = 64;
    public static final int MAX_DM_ROOM_ID_LENGTH = 128;

    public static final Set<String> ALLOWED_TYPES = Set.of(
            "text", "file-chunk", "dummy", "whiteboard", "codepad", "key-share", "hello");

    /**
     * Minimal routing metadata inspected by the blind relay.
     */
    public record RoutingHeader(byte version, String type, String roomId, String from) {
    }

    private final byte version;
    private final String type;
    private final String roomId;
    private final String from;
    private final long ts;
    private final long expiresAt;
    private final byte[] iv;
    private final byte[] ct;
    private final Map<String, byte[]> wrappedKeys;
    private final byte[] sig;
    private final byte[] pad;

    public Envelope(
            byte version,
            String type,
            String roomId,
            String from,
            long ts,
            long expiresAt,
            byte[] iv,
            byte[] ct,
            Map<String, byte[]> wrappedKeys,
            byte[] sig,
            byte[] pad) {
        if (version != VERSION) {
            throw new IllegalArgumentException("Unsupported envelope version: " + version);
        }
        if (!isValidType(type)) {
            throw new IllegalArgumentException("Invalid envelope type: " + type);
        }
        if (!isValidRoomId(roomId)) {
            throw new IllegalArgumentException("Invalid roomId: " + roomId);
        }
        if (!isValidIdentifier(from)) {
            throw new IllegalArgumentException("Invalid sender id");
        }
        this.version = version;
        this.type = type;
        this.roomId = roomId;
        this.from = from;
        this.ts = ts;
        this.expiresAt = expiresAt;
        this.iv = copyOrEmpty(iv);
        this.ct = copyOrEmpty(ct);
        TreeMap<String, byte[]> sorted = new TreeMap<>();
        if (wrappedKeys != null) {
            for (Map.Entry<String, byte[]> entry : wrappedKeys.entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null) {
                    sorted.put(entry.getKey(), entry.getValue().clone());
                }
            }
        }
        this.wrappedKeys = Collections.unmodifiableMap(sorted);
        this.sig = copyOrEmpty(sig);
        this.pad = copyOrEmpty(pad);
    }

    public byte getVersion() {
        return version;
    }

    public String getType() {
        return type;
    }

    public String getRoomId() {
        return roomId;
    }

    public String getFrom() {
        return from;
    }

    public long getTs() {
        return ts;
    }

    public long getExpiresAt() {
        return expiresAt;
    }

    public byte[] getIv() {
        return iv.clone();
    }

    public byte[] getCt() {
        return ct.clone();
    }

    public Map<String, byte[]> getWrappedKeys() {
        TreeMap<String, byte[]> copy = new TreeMap<>();
        for (Map.Entry<String, byte[]> entry : wrappedKeys.entrySet()) {
            copy.put(entry.getKey(), entry.getValue().clone());
        }
        return Collections.unmodifiableMap(copy);
    }

    public byte[] getSig() {
        return sig.clone();
    }

    public byte[] getPad() {
        return pad.clone();
    }

    /**
     * Deterministic bytes of fields 1-9 (version through wrappedKeys), excluding sig and pad.
     */
    public byte[] signatureInputBytes() {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(baos);
            writeSignedFields(out);
            out.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream failure", e);
        }
    }

    /**
     * Serializes the full envelope payload (prefixed with {@link FrameIO#FRAME_ENVELOPE}).
     */
    public byte[] toPayload() {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(baos);
            out.writeByte(FrameIO.FRAME_ENVELOPE);
            writeSignedFields(out);
            writeBytes(out, sig);
            writeBytes(out, pad);
            out.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream failure", e);
        }
    }

    private void writeSignedFields(DataOutputStream out) throws IOException {
        out.writeByte(version);
        out.writeUTF(type);
        out.writeUTF(roomId);
        out.writeUTF(from);
        out.writeLong(ts);
        out.writeLong(expiresAt);
        writeBytes(out, iv);
        writeBytes(out, ct);
        out.writeInt(wrappedKeys.size());
        for (Map.Entry<String, byte[]> entry : wrappedKeys.entrySet()) {
            out.writeUTF(entry.getKey());
            writeBytes(out, entry.getValue());
        }
    }

    /**
     * Parses only the routing header ({@code version}, {@code type}, {@code roomId}, {@code from})
     * so the server relay never reads {@code iv}, {@code ct}, {@code wrappedKeys}, or {@code sig}.
     * Returns {@code null} if invalid.
     */
    public static RoutingHeader parseRoutingHeader(byte[] payload) {
        if (payload == null || payload.length < 2 || payload[0] != FrameIO.FRAME_ENVELOPE) {
            return null;
        }
        try {
            DataInputStream in = new DataInputStream(
                    new ByteArrayInputStream(payload, 1, payload.length - 1));
            byte version = in.readByte();
            if (version != VERSION) {
                return null;
            }
            String type = in.readUTF();
            if (!isValidType(type)) {
                return null;
            }
            String roomId = in.readUTF();
            if (!isValidRoomId(roomId)) {
                return null;
            }
            String from = in.readUTF();
            if (!isValidIdentifier(from)) {
                return null;
            }
            return new RoutingHeader(version, type, roomId, from);
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Parses and validates a complete envelope payload.
     */
    public static Envelope fromPayload(byte[] payload) throws IOException {
        if (payload == null || payload.length < 2 || payload[0] != FrameIO.FRAME_ENVELOPE) {
            throw new IOException("Not an envelope frame");
        }
        DataInputStream in = new DataInputStream(
                new ByteArrayInputStream(payload, 1, payload.length - 1));
        byte version = in.readByte();
        if (version != VERSION) {
            throw new IOException("Unsupported envelope version: " + version);
        }
        String type = in.readUTF();
        if (!isValidType(type)) {
            throw new IOException("Invalid envelope type: " + type);
        }
        String roomId = in.readUTF();
        if (!isValidRoomId(roomId)) {
            throw new IOException("Invalid roomId");
        }
        String from = in.readUTF();
        if (!isValidIdentifier(from)) {
            throw new IOException("Invalid sender id");
        }
        long ts = in.readLong();
        long expiresAt = in.readLong();
        byte[] iv = readBytes(in);
        byte[] ct = readBytes(in);

        int keyCount = in.readInt();
        if (keyCount < 0 || keyCount > in.available()) {
            throw new IOException("Invalid wrappedKeys count: " + keyCount);
        }
        TreeMap<String, byte[]> wrappedKeys = new TreeMap<>();
        for (int i = 0; i < keyCount; i++) {
            String userId = in.readUTF();
            if (!isValidIdentifier(userId)) {
                throw new IOException("Invalid wrappedKey userId");
            }
            byte[] wrapped = readBytes(in);
            wrappedKeys.put(userId, wrapped);
        }

        byte[] sig = readBytes(in);
        byte[] pad = readBytes(in);
        if (in.available() != 0) {
            throw new IOException("Trailing bytes in envelope payload");
        }
        return new Envelope(version, type, roomId, from, ts, expiresAt, iv, ct, wrappedKeys, sig, pad);
    }

    public static boolean isValidType(String type) {
        return type != null && ALLOWED_TYPES.contains(type);
    }

    public static boolean isValidIdentifier(String id) {
        return id != null && !id.isBlank() && id.length() <= MAX_ID_LENGTH;
    }

    public static boolean isValidRoomId(String roomId) {
        if (roomId == null || roomId.isBlank()) {
            return false;
        }
        int limit = (roomId.startsWith("dm:") || roomId.startsWith("p2p:"))
                ? MAX_DM_ROOM_ID_LENGTH
                : MAX_ID_LENGTH;
        return roomId.length() <= limit;
    }

    public static String getDmRoomId(String userA, String userB) {
        return buildPairRoomId("dm:", userA, userB);
    }

    public static String getP2pRoomId(String userA, String userB) {
        return buildPairRoomId("p2p:", userA, userB);
    }

    public static String[] parseDmRoomId(String roomId) {
        return parsePairRoomId(roomId, "dm:", true);
    }

    public static String[] parseP2pRoomId(String roomId) {
        return parsePairRoomId(roomId, "p2p:", false);
    }

    public static String getDmPeerFromRoomId(String roomId, String myUsername) {
        return getPairPeerFromRoomId(roomId, "dm:", myUsername, true);
    }

    public static String getP2pPeerFromRoomId(String roomId, String myUsername) {
        return getPairPeerFromRoomId(roomId, "p2p:", myUsername, false);
    }

    private static String buildPairRoomId(String prefix, String userA, String userB) {
        if (userA == null || userB == null) {
            throw new IllegalArgumentException("Usernames must not be null");
        }
        String a = userA.trim().toLowerCase(java.util.Locale.ROOT);
        String b = userB.trim().toLowerCase(java.util.Locale.ROOT);
        if (a.isEmpty() || b.isEmpty()) {
            throw new IllegalArgumentException("Usernames must not be blank");
        }
        return a.compareTo(b) < 0 ? prefix + a + ":" + b : prefix + b + ":" + a;
    }

    private static String[] parsePairRoomId(String roomId, String prefix, boolean strictUsername) {
        if (roomId == null || !roomId.startsWith(prefix)) {
            return null;
        }
        String[] parts = roomId.split(":", -1);
        if (parts.length != 3) {
            return null;
        }
        String userA = parts[1];
        String userB = parts[2];
        boolean validA = strictUsername ? isCanonicalUsername(userA) : isP2pParticipant(userA);
        boolean validB = strictUsername ? isCanonicalUsername(userB) : isP2pParticipant(userB);
        if (!validA || !validB || userA.compareTo(userB) >= 0) {
            return null;
        }
        return new String[] { userA, userB };
    }

    private static String getPairPeerFromRoomId(
            String roomId, String prefix, String myUsername, boolean strictUsername) {
        if (myUsername == null) {
            return null;
        }
        String[] participants = parsePairRoomId(roomId, prefix, strictUsername);
        if (participants == null) {
            return null;
        }
        String me = myUsername.trim().toLowerCase(java.util.Locale.ROOT);
        if (participants[0].equals(me)) {
            return participants[1];
        }
        if (participants[1].equals(me)) {
            return participants[0];
        }
        return null;
    }

    private static boolean isP2pParticipant(String u) {
        if (u == null || u.isEmpty() || u.length() > MAX_ID_LENGTH) {
            return false;
        }
        for (int i = 0; i < u.length(); i++) {
            char c = u.charAt(i);
            if (c == ':' || Character.isWhitespace(c)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isCanonicalUsername(String u) {
        if (u == null || u.length() < 3 || u.length() > 32) {
            return false;
        }
        for (int i = 0; i < u.length(); i++) {
            char c = u.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) {
                return false;
            }
        }
        return true;
    }

    private static void writeBytes(DataOutputStream out, byte[] bytes) throws IOException {
        out.writeInt(bytes.length);
        if (bytes.length > 0) {
            out.write(bytes);
        }
    }

    private static byte[] readBytes(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > in.available()) {
            throw new IOException("Invalid byte array length in envelope: " + len);
        }
        byte[] buf = new byte[len];
        if (len > 0) {
            in.readFully(buf);
        }
        return buf;
    }

    private static byte[] copyOrEmpty(byte[] bytes) {
        return bytes == null ? new byte[0] : bytes.clone();
    }
}
