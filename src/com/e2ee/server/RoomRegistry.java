package com.e2ee.server;

import com.e2ee.common.Control;
import com.e2ee.common.Envelope;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Thread-safe in-memory room membership and blind-relay routing table.
 * Enforces group room ceiling (6), reserved dm: ceiling (2), and per-connection room cap (40).
 */
public final class RoomRegistry {

    public static final int MAX_GROUP_MEMBERS = 6;
    public static final int MAX_DM_MEMBERS = 2;
    public static final int MAX_ROOMS_PER_CONNECTION = 40;

    public enum JoinStatus {
        JOINED,
        ALREADY_JOINED,
        ROOM_FULL,
        TOO_MANY_ROOMS,
        INVALID_ROOM
    }

    private final Map<String, Set<ClientHandler>> rooms = new HashMap<>();
    private final Map<ClientHandler, Set<String>> clientRooms = new HashMap<>();

    public JoinStatus join(ClientHandler client, String roomId) {
        if (!Envelope.isValidRoomId(roomId)) {
            return JoinStatus.INVALID_ROOM;
        }

        List<ClientHandler> recipients;
        byte[] presenceFrame;

        synchronized (this) {
            Set<String> joined = clientRooms.get(client);
            if (joined != null && joined.contains(roomId)) {
                recipients = snapshotMembersLocked(roomId);
                presenceFrame = buildPresencePayloadLocked(roomId);
                // Re-send presence for idempotent join outside lock.
                return sendPresenceAndReturn(recipients, presenceFrame, JoinStatus.ALREADY_JOINED);
            }

            if (joined != null && joined.size() >= MAX_ROOMS_PER_CONNECTION) {
                return JoinStatus.TOO_MANY_ROOMS;
            }

            Set<ClientHandler> room = rooms.get(roomId);
            int maxMembers = roomId.startsWith("dm:") ? MAX_DM_MEMBERS : MAX_GROUP_MEMBERS;
            if (room != null && room.size() >= maxMembers) {
                return JoinStatus.ROOM_FULL;
            }

            if (room == null) {
                room = new LinkedHashSet<>();
                rooms.put(roomId, room);
            }
            if (joined == null) {
                joined = new LinkedHashSet<>();
                clientRooms.put(client, joined);
            }

            room.add(client);
            joined.add(roomId);

            recipients = snapshotMembersLocked(roomId);
            presenceFrame = buildPresencePayloadLocked(roomId);
        }

        broadcastRaw(recipients, presenceFrame);
        return JoinStatus.JOINED;
    }

    public void leave(ClientHandler client, String roomId) {
        if (roomId == null) {
            return;
        }
        List<ClientHandler> recipients = null;
        byte[] presenceFrame = null;

        synchronized (this) {
            Set<String> joined = clientRooms.get(client);
            if (joined == null || !joined.remove(roomId)) {
                return;
            }
            if (joined.isEmpty()) {
                clientRooms.remove(client);
            }

            Set<ClientHandler> room = rooms.get(roomId);
            if (room == null) {
                return;
            }
            room.remove(client);
            if (room.isEmpty()) {
                rooms.remove(roomId);
            } else {
                recipients = snapshotMembersLocked(roomId);
                presenceFrame = buildPresencePayloadLocked(roomId);
            }
        }

        if (recipients != null) {
            broadcastRaw(recipients, presenceFrame);
        }
    }

    public void leaveAll(ClientHandler client) {
        List<Map.Entry<List<ClientHandler>, byte[]>> notifications = new ArrayList<>();

        synchronized (this) {
            Set<String> joined = clientRooms.remove(client);
            if (joined == null || joined.isEmpty()) {
                return;
            }
            for (String roomId : joined) {
                Set<ClientHandler> room = rooms.get(roomId);
                if (room == null) {
                    continue;
                }
                room.remove(client);
                if (room.isEmpty()) {
                    rooms.remove(roomId);
                } else {
                    notifications.add(Map.entry(
                            snapshotMembersLocked(roomId),
                            buildPresencePayloadLocked(roomId)));
                }
            }
        }

        for (Map.Entry<List<ClientHandler>, byte[]> entry : notifications) {
            broadcastRaw(entry.getKey(), entry.getValue());
        }
    }

    /**
     * Forwards the exact original frame bytes to every other member in {@code roomId}.
     * Never echoes back to {@code sender}, and silently drops envelopes for unjoined rooms.
     *
     * @return number of live peer recipients forwarded to, or {@code -1} if {@code sender} has not
     *     joined {@code roomId}
     */
    public int forwardEnvelope(ClientHandler sender, String roomId, byte[] rawPayload) {
        List<ClientHandler> peers;
        synchronized (this) {
            Set<ClientHandler> room = rooms.get(roomId);
            if (room == null || !room.contains(sender)) {
                return -1;
            }
            peers = new ArrayList<>(room.size());
            for (ClientHandler member : room) {
                if (member != sender) {
                    peers.add(member);
                }
            }
        }

        for (ClientHandler peer : peers) {
            peer.sendRawFrame(rawPayload);
        }
        return peers.size();
    }

    public synchronized int getRoomCount() {
        return rooms.size();
    }

    public synchronized int getMemberCount(String roomId) {
        Set<ClientHandler> room = rooms.get(roomId);
        return room == null ? 0 : room.size();
    }

    private JoinStatus sendPresenceAndReturn(
            List<ClientHandler> recipients, byte[] presenceFrame, JoinStatus status) {
        broadcastRaw(recipients, presenceFrame);
        return status;
    }

    private List<ClientHandler> snapshotMembersLocked(String roomId) {
        Set<ClientHandler> room = rooms.get(roomId);
        return room == null ? List.of() : new ArrayList<>(room);
    }

    private byte[] buildPresencePayloadLocked(String roomId) {
        Set<ClientHandler> room = rooms.get(roomId);
        List<String> users = new ArrayList<>();
        if (room != null) {
            for (ClientHandler member : room) {
                users.add(member.getDisplayName());
            }
        }
        return Control.presence(roomId, users).toPayload();
    }

    private static void broadcastRaw(List<ClientHandler> recipients, byte[] payload) {
        for (ClientHandler member : recipients) {
            member.sendRawFrame(payload);
        }
    }
}
