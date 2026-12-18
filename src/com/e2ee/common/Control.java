package com.e2ee.common;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Binary wire control message (payload type 0x01).
 * Format: op (UTF) + int count + string key/value pairs.
 */
public final class Control {

    public static final String OP_JOIN = "JOIN";
    public static final String OP_LEAVE = "LEAVE";
    public static final String OP_PRESENCE = "PRESENCE";
    public static final String OP_ERROR = "ERROR";

    public static final String OP_REGISTER = "REGISTER";
    public static final String OP_LOGIN = "LOGIN";
    public static final String OP_AUTH = "AUTH";
    public static final String OP_LOGOUT = "LOGOUT";
    public static final String OP_LOOKUP_KEYS = "LOOKUP_KEYS";
    public static final String OP_REPLACE_KEYS = "REPLACE_KEYS";

    public static final String OP_REGISTER_OK = "REGISTER_OK";
    public static final String OP_LOGIN_OK = "LOGIN_OK";
    public static final String OP_AUTH_OK = "AUTH_OK";
    public static final String OP_LOGOUT_OK = "LOGOUT_OK";
    public static final String OP_LOOKUP_KEYS_OK = "LOOKUP_KEYS_OK";
    public static final String OP_REPLACE_KEYS_OK = "REPLACE_KEYS_OK";
    public static final String OP_AUTH_ERR = "AUTH_ERR";

    public static final String OP_READY = "READY";
    public static final String OP_MAILBOX_SYNC_START = "MAILBOX_SYNC_START";
    public static final String OP_MAILBOX_ITEM = "MAILBOX_ITEM";
    public static final String OP_MAILBOX_SYNC_DONE = "MAILBOX_SYNC_DONE";
    public static final String OP_MAILBOX_ACK = "MAILBOX_ACK";
    public static final String OP_MAILBOX_ACK_OK = "MAILBOX_ACK_OK";
    public static final String OP_MAILBOX_QUEUED = "MAILBOX_QUEUED";

    private static final int MAX_OP_LENGTH = 64;
    private static final int MAX_KEY_LENGTH = 64;
    private static final int MAX_VALUE_LENGTH = 16384;
    private static final int MAX_PARAM_COUNT = 256;

    private final String op;
    private final Map<String, String> params;

    public Control(String op, Map<String, String> params) {
        if (op == null || op.isBlank() || op.length() > MAX_OP_LENGTH) {
            throw new IllegalArgumentException("Invalid control op");
        }
        this.op = op;
        LinkedHashMap<String, String> copy = new LinkedHashMap<>();
        if (params != null) {
            for (Map.Entry<String, String> entry : params.entrySet()) {
                String k = entry.getKey();
                String v = entry.getValue();
                if (k == null || k.isBlank() || k.length() > MAX_KEY_LENGTH) {
                    throw new IllegalArgumentException("Invalid control param key");
                }
                if (v == null || v.length() > MAX_VALUE_LENGTH) {
                    throw new IllegalArgumentException("Invalid control param value for " + k);
                }
                copy.put(k, v);
            }
        }
        this.params = Collections.unmodifiableMap(copy);
    }

    public String getOp() {
        return op;
    }

    public Map<String, String> getParams() {
        return params;
    }

    public String get(String key) {
        return params.get(key);
    }

    public byte[] toPayload() {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(baos);
            out.writeByte(FrameIO.FRAME_CONTROL);
            out.writeUTF(op);
            out.writeInt(params.size());
            for (Map.Entry<String, String> entry : params.entrySet()) {
                out.writeUTF(entry.getKey());
                out.writeUTF(entry.getValue());
            }
            out.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream failure", e);
        }
    }

    public static Control fromPayload(byte[] payload) throws IOException {
        if (payload == null || payload.length < 2 || payload[0] != FrameIO.FRAME_CONTROL) {
            throw new IOException("Not a control frame");
        }
        DataInputStream in = new DataInputStream(
                new ByteArrayInputStream(payload, 1, payload.length - 1));
        String op = in.readUTF();
        if (op.isBlank() || op.length() > MAX_OP_LENGTH) {
            throw new IOException("Invalid control op");
        }
        int count = in.readInt();
        if (count < 0 || count > MAX_PARAM_COUNT) {
            throw new IOException("Invalid control param count: " + count);
        }
        LinkedHashMap<String, String> params = new LinkedHashMap<>();
        for (int i = 0; i < count; i++) {
            String key = in.readUTF();
            if (key.isBlank() || key.length() > MAX_KEY_LENGTH) {
                throw new IOException("Invalid control param key");
            }
            String value = in.readUTF();
            if (value.length() > MAX_VALUE_LENGTH) {
                throw new IOException("Control param value too large");
            }
            params.put(key, value);
        }
        if (in.available() != 0) {
            throw new IOException("Trailing bytes in control frame");
        }
        return new Control(op, params);
    }

    public static Control join(String roomId, String name) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        map.put("roomId", roomId);
        if (name != null && !name.isBlank()) {
            map.put("name", name);
        }
        return new Control(OP_JOIN, map);
    }

    public static Control leave(String roomId) {
        return new Control(OP_LEAVE, Map.of("roomId", roomId));
    }

    public static Control presence(String roomId, List<String> users) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        map.put("roomId", roomId);
        map.put("userCount", String.valueOf(users.size()));
        for (int i = 0; i < users.size(); i++) {
            map.put("user." + i, users.get(i));
        }
        return new Control(OP_PRESENCE, map);
    }

    public static Control error(String reason, String roomId) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        map.put("reason", reason);
        if (roomId != null && !roomId.isBlank()) {
            map.put("roomId", roomId);
        }
        return new Control(OP_ERROR, map);
    }

    public static Control register(
            String reqId,
            String username,
            String loginSecret,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("username", username);
        map.put("loginSecret", loginSecret);
        map.put("rsaPublicKey", rsaPublicKeyB64);
        map.put("ecdsaPublicKey", ecdsaPublicKeyB64);
        return new Control(OP_REGISTER, map);
    }

    public static Control login(String reqId, String username, String loginSecret) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("username", username);
        map.put("loginSecret", loginSecret);
        return new Control(OP_LOGIN, map);
    }

    public static Control auth(String reqId, String token) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("token", token);
        return new Control(OP_AUTH, map);
    }

    public static Control logout(String reqId, String token) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        putIfPresent(map, "token", token);
        return new Control(OP_LOGOUT, map);
    }

    public static Control lookupKeys(String reqId, String username) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("username", username);
        return new Control(OP_LOOKUP_KEYS, map);
    }

    public static Control replaceKeys(
            String reqId, String rsaPublicKeyB64, String ecdsaPublicKeyB64) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("rsaPublicKey", rsaPublicKeyB64);
        map.put("ecdsaPublicKey", ecdsaPublicKeyB64);
        return new Control(OP_REPLACE_KEYS, map);
    }

    public static Control registerOk(String reqId, String username, String token, long expiresAt) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("username", username);
        map.put("token", token);
        map.put("expiresAt", String.valueOf(expiresAt));
        return new Control(OP_REGISTER_OK, map);
    }

    public static Control loginOk(
            String reqId,
            String username,
            String token,
            long expiresAt,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("username", username);
        map.put("token", token);
        map.put("expiresAt", String.valueOf(expiresAt));
        map.put("rsaPublicKey", rsaPublicKeyB64);
        map.put("ecdsaPublicKey", ecdsaPublicKeyB64);
        return new Control(OP_LOGIN_OK, map);
    }

    public static Control authOk(String reqId, String username) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("username", username);
        return new Control(OP_AUTH_OK, map);
    }

    public static Control logoutOk(String reqId) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        return new Control(OP_LOGOUT_OK, map);
    }

    public static Control lookupKeysOk(
            String reqId, String username, String rsaPublicKeyB64, String ecdsaPublicKeyB64) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("username", username);
        map.put("rsaPublicKey", rsaPublicKeyB64);
        map.put("ecdsaPublicKey", ecdsaPublicKeyB64);
        return new Control(OP_LOOKUP_KEYS_OK, map);
    }

    public static Control replaceKeysOk(String reqId, String username) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("username", username);
        return new Control(OP_REPLACE_KEYS_OK, map);
    }

    public static Control authErr(String reqId, String op, String reason, String message) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        putIfPresent(map, "op", op);
        map.put("reason", reason);
        putIfPresent(map, "message", message);
        return new Control(OP_AUTH_ERR, map);
    }

    public static Control ready() {
        return ready(null);
    }

    public static Control ready(String reqId) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        return new Control(OP_READY, map);
    }

    public static Control mailboxSyncStart(String reqId, int count) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("count", String.valueOf(count));
        return new Control(OP_MAILBOX_SYNC_START, map);
    }

    public static Control mailboxItem(
            String id,
            String roomId,
            String from,
            String type,
            long enqueuedAtMs,
            long expiresAtMs) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        map.put("id", id);
        map.put("roomId", roomId);
        map.put("from", from);
        map.put("type", type);
        map.put("enqueuedAt", String.valueOf(enqueuedAtMs));
        map.put("expiresAt", String.valueOf(expiresAtMs));
        return new Control(OP_MAILBOX_ITEM, map);
    }

    public static Control mailboxSyncDone(String reqId, int deliveredCount) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        putIfPresent(map, "reqId", reqId);
        map.put("deliveredCount", String.valueOf(deliveredCount));
        return new Control(OP_MAILBOX_SYNC_DONE, map);
    }

    public static Control mailboxAck(String id) {
        return new Control(OP_MAILBOX_ACK, Map.of("id", id));
    }

    public static Control mailboxAckOk(String id, boolean removed) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        map.put("id", id);
        map.put("removed", String.valueOf(removed));
        return new Control(OP_MAILBOX_ACK_OK, map);
    }

    public static Control mailboxQueued(
            String roomId, String recipient, String type, long expiresAtMs) {
        LinkedHashMap<String, String> map = new LinkedHashMap<>();
        map.put("roomId", roomId);
        map.put("recipient", recipient);
        map.put("type", type);
        map.put("expiresAt", String.valueOf(expiresAtMs));
        return new Control(OP_MAILBOX_QUEUED, map);
    }

    private static void putIfPresent(Map<String, String> map, String key, String value) {
        if (value != null && !value.isBlank()) {
            map.put(key, value);
        }
    }

    public List<String> getPresenceUsers() {
        String countRaw = params.get("userCount");
        if (countRaw == null) {
            return List.of();
        }
        int count;
        try {
            count = Integer.parseInt(countRaw);
        } catch (NumberFormatException e) {
            return List.of();
        }
        if (count <= 0 || count > MAX_PARAM_COUNT) {
            return List.of();
        }
        ArrayList<String> users = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            String u = params.get("user." + i);
            if (u != null) {
                users.add(u);
            }
        }
        return Collections.unmodifiableList(users);
    }
}
