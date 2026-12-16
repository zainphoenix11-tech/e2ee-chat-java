package com.e2ee.server;

import com.e2ee.common.Control;
import com.e2ee.common.Envelope;
import com.e2ee.common.FrameIO;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;

/**
 * Per-connection relay handler running on the server's {@code ExecutorService}.
 * Inspects only control frames and envelope routing headers; forwards raw envelope bytes unchanged.
 */
public final class ClientHandler implements Runnable {

    private final long connectionId;
    private final Socket socket;
    private final RoomRegistry registry;
    private final ChatServer server;
    private final Object writeLock = new Object();

    private OutputStream out;
    private volatile String displayName;
    private volatile boolean closed;

    public ClientHandler(long connectionId, Socket socket, RoomRegistry registry, ChatServer server) {
        this.connectionId = connectionId;
        this.socket = socket;
        this.registry = registry;
        this.server = server;
        this.displayName = "client-" + connectionId;
    }

    public String getDisplayName() {
        return displayName;
    }

    @Override
    public void run() {
        try {
            InputStream in = socket.getInputStream();
            synchronized (writeLock) {
                this.out = socket.getOutputStream();
            }

            while (!closed) {
                byte[] payload;
                try {
                    payload = FrameIO.readFrame(in);
                } catch (IOException e) {
                    // Oversize frame, malformed length, or stream closed: drop connection cleanly.
                    break;
                }
                if (payload == null) {
                    break;
                }
                handlePayload(payload);
            }
        } catch (IOException ignored) {
            // Connection dropped or closed during setup.
        } finally {
            close();
            registry.leaveAll(this);
            server.unregisterHandler(this);
        }
    }

    private void handlePayload(byte[] payload) {
        if (payload.length == 0) {
            return;
        }
        byte kind = payload[0];
        if (kind == FrameIO.FRAME_CONTROL) {
            handleControl(payload);
        } else if (kind == FrameIO.FRAME_ENVELOPE) {
            Envelope.RoutingHeader header = Envelope.parseRoutingHeader(payload);
            if (header == null) {
                // Invalid envelope header: drop silently.
                return;
            }
            registry.forwardEnvelope(this, header.roomId(), payload);
        }
        // Unknown frame kind: drop silently.
    }

    private void handleControl(byte[] payload) {
        Control control;
        try {
            control = Control.fromPayload(payload);
        } catch (IOException e) {
            // Malformed control frame: drop silently.
            return;
        }

        String op = control.getOp();
        if (Control.OP_JOIN.equals(op)) {
            String roomId = control.get("roomId");
            String name = control.get("name");
            if (Envelope.isValidIdentifier(name)) {
                this.displayName = name;
            }
            RoomRegistry.JoinStatus status = registry.join(this, roomId);
            switch (status) {
                case ROOM_FULL -> sendRawFrame(Control.error("room-full", roomId).toPayload());
                case TOO_MANY_ROOMS -> sendRawFrame(Control.error("too-many-rooms", roomId).toPayload());
                case INVALID_ROOM, JOINED, ALREADY_JOINED -> {
                    // INVALID_ROOM is dropped silently; JOINED/ALREADY_JOINED already emit presence.
                }
            }
        } else if (Control.OP_LEAVE.equals(op)) {
            String roomId = control.get("roomId");
            if (Envelope.isValidRoomId(roomId)) {
                registry.leave(this, roomId);
            }
        }
    }

    /**
     * Sends a pre-framed payload to this client, synchronizing writes on {@link #writeLock}.
     */
    public void sendRawFrame(byte[] payload) {
        if (closed) {
            return;
        }
        synchronized (writeLock) {
            if (closed || out == null) {
                return;
            }
            try {
                FrameIO.writeFrame(out, payload);
            } catch (IOException e) {
                close();
            }
        }
    }

    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            socket.close();
        } catch (IOException ignored) {
            // Best-effort close.
        }
    }
}
