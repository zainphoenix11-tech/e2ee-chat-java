package com.e2ee.server;

import com.e2ee.common.Control;
import com.e2ee.common.Envelope;
import com.e2ee.common.FrameIO;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;

/**
 * Per-connection relay handler running on the server's {@code ExecutorService}.
 * When account authentication is enabled, requires {@code AUTH} within 5 seconds before any
 * room join or envelope relay, enforces single active connection per account, and drops frames
 * whose {@code from} does not match the authenticated username.
 */
public final class ClientHandler implements Runnable {

    private final long connectionId;
    private final Socket socket;
    private final RoomRegistry registry;
    private final ChatServer server;
    private final Object writeLock = new Object();
    private final String clientIp;

    private OutputStream out;
    private volatile String displayName;
    private volatile String authenticatedUsername;
    private volatile String currentToken;
    private volatile boolean closed;

    public ClientHandler(long connectionId, Socket socket, RoomRegistry registry, ChatServer server) {
        this.connectionId = connectionId;
        this.socket = socket;
        this.registry = registry;
        this.server = server;
        this.displayName = "client-" + connectionId;
        InetAddress addr = socket.getInetAddress();
        this.clientIp = addr == null ? "unknown" : addr.getHostAddress();
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getAuthenticatedUsername() {
        return authenticatedUsername;
    }

    @Override
    public void run() {
        try {
            InputStream in = socket.getInputStream();
            synchronized (writeLock) {
                this.out = socket.getOutputStream();
            }

            long authDeadlineMs = server.isAuthRequired()
                    ? server.getClock().getAsLong() + server.getAuthTimeoutMs()
                    : 0L;

            while (!closed) {
                if (server.isAuthRequired() && authenticatedUsername == null) {
                    long remaining = authDeadlineMs - server.getClock().getAsLong();
                    if (remaining <= 0) {
                        sendRawFrame(Control.error("auth-timeout", null).toPayload());
                        break;
                    }
                    socket.setSoTimeout((int) Math.min(Integer.MAX_VALUE, remaining));
                } else {
                    socket.setSoTimeout(0);
                }

                byte[] payload;
                try {
                    payload = FrameIO.readFrame(in);
                } catch (SocketTimeoutException timeout) {
                    sendRawFrame(Control.error("auth-timeout", null).toPayload());
                    break;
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
            if (server.isAuthRequired() && authenticatedUsername == null) {
                sendRawFrame(Control.error("auth-required", null).toPayload());
                return;
            }
            Envelope.RoutingHeader header = Envelope.parseRoutingHeader(payload);
            if (header == null) {
                // Invalid envelope header: drop silently.
                return;
            }
            if (server.isAuthRequired() && !authenticatedUsername.equals(header.from())) {
                // Drop spoofed 'from' frames silently without forwarding.
                return;
            }
            int delivered = registry.forwardEnvelope(this, header.roomId(), payload);
            if (delivered == 0 && server.isAuthRequired() && server.getMailboxStore() != null) {
                maybeQueueOfflineDm(header, payload);
            }
        }
    }

    private void handleControl(byte[] payload) {
        Control control;
        try {
            control = Control.fromPayload(payload);
        } catch (IOException e) {
            return;
        }

        String op = control.getOp();
        if (server.isAuthRequired()) {
            switch (op) {
                case Control.OP_REGISTER -> {
                    handleRegister(control);
                    return;
                }
                case Control.OP_LOGIN -> {
                    handleLogin(control);
                    return;
                }
                case Control.OP_AUTH -> {
                    handleAuth(control);
                    return;
                }
                case Control.OP_LOGOUT -> {
                    handleLogout(control);
                    return;
                }
                default -> {
                    if (authenticatedUsername == null) {
                        sendRawFrame(Control.error("auth-required", control.get("roomId")).toPayload());
                        return;
                    }
                }
            }
            if (Control.OP_LOOKUP_KEYS.equals(op)) {
                handleLookupKeys(control);
                return;
            }
            if (Control.OP_REPLACE_KEYS.equals(op)) {
                handleReplaceKeys(control);
                return;
            }
            if (Control.OP_READY.equals(op)) {
                handleReady(control);
                return;
            }
            if (Control.OP_MAILBOX_ACK.equals(op)) {
                handleMailboxAck(control);
                return;
            }
        }

        if (Control.OP_JOIN.equals(op)) {
            String roomId = control.get("roomId");
            if (server.isAuthRequired()) {
                this.displayName = authenticatedUsername;
                if (roomId != null && roomId.startsWith("dm:")) {
                    String[] participants = Envelope.parseDmRoomId(roomId);
                    if (participants == null
                            || (!participants[0].equals(authenticatedUsername)
                                    && !participants[1].equals(authenticatedUsername))) {
                        sendRawFrame(Control.error("invalid-room", roomId).toPayload());
                        return;
                    }
                }
            } else {
                String name = control.get("name");
                if (Envelope.isValidIdentifier(name)) {
                    this.displayName = name;
                }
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

    private void handleRegister(Control control) {
        String reqId = control.get("reqId");
        String username = control.get("username");
        String loginSecret = control.get("loginSecret");
        String rsaPub = control.get("rsaPublicKey");
        String ecdsaPub = control.get("ecdsaPublicKey");

        if (!AccountStore.isValidUsername(username)) {
            sendRawFrame(Control.authErr(reqId, Control.OP_REGISTER, "invalid-username",
                    "Username must be 3-32 letters, numbers, or underscores.").toPayload());
            return;
        }
        if (AccountStore.decodeLoginSecret(loginSecret) == null) {
            sendRawFrame(Control.authErr(reqId, Control.OP_REGISTER, "invalid-secret",
                    "Invalid login secret format.").toPayload());
            return;
        }
        if (!AccountStore.isValidPublicKeyB64(rsaPub) || !AccountStore.isValidPublicKeyB64(ecdsaPub)) {
            sendRawFrame(Control.authErr(reqId, Control.OP_REGISTER, "invalid-keys",
                    "Invalid public key payload.").toPayload());
            return;
        }

        try {
            server.getAccountStore().createAccount(
                    username, loginSecret, rsaPub, ecdsaPub, server.getClock().getAsLong());
            SessionStore.IssuedSession session = server.getSessionStore().createSession(username);
            sendRawFrame(Control.registerOk(
                    reqId, session.username(), session.token(), session.expiresAtMs()).toPayload());
        } catch (AccountStore.AccountExistsException e) {
            sendRawFrame(Control.authErr(reqId, Control.OP_REGISTER, "username-taken",
                    "Username is already registered.").toPayload());
        } catch (IOException e) {
            sendRawFrame(Control.authErr(reqId, Control.OP_REGISTER, "server-error",
                    "Failed to persist account.").toPayload());
        }
    }

    private void handleLogin(Control control) {
        String reqId = control.get("reqId");
        String username = control.get("username");
        String loginSecret = control.get("loginSecret");

        if (!AccountStore.isValidUsername(username)) {
            sendRawFrame(Control.authErr(reqId, Control.OP_LOGIN, "invalid-credentials",
                    "Invalid username or password.").toPayload());
            return;
        }

        AuthRateLimiter.Decision decision =
                server.getRateLimiter().checkLoginAllowed(username, clientIp);
        if (!decision.allowed()) {
            sendRawFrame(Control.authErr(reqId, Control.OP_LOGIN, "rate-limited",
                    "Too many failed login attempts. Try again later.").toPayload());
            return;
        }

        AccountStore.PublicKeys verified =
                server.getAccountStore().verifyLogin(username, loginSecret);
        if (verified == null) {
            server.getRateLimiter().recordLoginFailure(username, clientIp);
            sendRawFrame(Control.authErr(reqId, Control.OP_LOGIN, "invalid-credentials",
                    "Invalid username or password.").toPayload());
            return;
        }

        server.getRateLimiter().resetLoginFailures(username, clientIp);
        SessionStore.IssuedSession session = server.getSessionStore().createSession(verified.username());
        sendRawFrame(Control.loginOk(
                reqId,
                verified.username(),
                session.token(),
                session.expiresAtMs(),
                verified.rsaPublicKeyB64(),
                verified.ecdsaPublicKeyB64()).toPayload());
    }

    private void handleAuth(Control control) {
        String reqId = control.get("reqId");
        String token = control.get("token");
        SessionStore.SessionInfo session = server.getSessionStore().validateToken(token);
        if (session == null) {
            sendRawFrame(Control.authErr(reqId, Control.OP_AUTH, "invalid-token",
                    "Invalid or expired session token.").toPayload());
            sendRawFrame(Control.error("invalid-token", null).toPayload());
            close();
            return;
        }

        this.authenticatedUsername = session.username();
        this.displayName = session.username();
        this.currentToken = token;
        server.registerActiveConnection(session.username(), this);
        sendRawFrame(Control.authOk(reqId, session.username()).toPayload());
    }

    private void handleLogout(Control control) {
        String reqId = control.get("reqId");
        String token = control.get("token");
        if (token == null || token.isBlank()) {
            token = this.currentToken;
        }
        if (token != null && !token.isBlank()) {
            server.getSessionStore().revokeToken(token);
        }
        sendRawFrame(Control.logoutOk(reqId).toPayload());
        close();
    }

    private void handleLookupKeys(Control control) {
        String reqId = control.get("reqId");
        String targetUser = control.get("username");
        if (!AccountStore.isValidUsername(targetUser)) {
            sendRawFrame(Control.authErr(reqId, Control.OP_LOOKUP_KEYS, "not-found",
                    "User not found.").toPayload());
            return;
        }
        AccountStore.PublicKeys keys = server.getAccountStore().getPublicKeys(targetUser);
        if (keys == null) {
            sendRawFrame(Control.authErr(reqId, Control.OP_LOOKUP_KEYS, "not-found",
                    "User not found.").toPayload());
            return;
        }
        sendRawFrame(Control.lookupKeysOk(
                reqId, keys.username(), keys.rsaPublicKeyB64(), keys.ecdsaPublicKeyB64()).toPayload());
    }

    private void handleReplaceKeys(Control control) {
        String reqId = control.get("reqId");
        String rsaPub = control.get("rsaPublicKey");
        String ecdsaPub = control.get("ecdsaPublicKey");
        if (!AccountStore.isValidPublicKeyB64(rsaPub) || !AccountStore.isValidPublicKeyB64(ecdsaPub)) {
            sendRawFrame(Control.authErr(reqId, Control.OP_REPLACE_KEYS, "invalid-keys",
                    "Invalid public keys.").toPayload());
            return;
        }
        try {
            boolean updated = server.getAccountStore().replacePublicKeys(
                    authenticatedUsername, rsaPub, ecdsaPub);
            if (!updated) {
                sendRawFrame(Control.authErr(reqId, Control.OP_REPLACE_KEYS, "not-found",
                        "Account not found.").toPayload());
                return;
            }
            sendRawFrame(Control.replaceKeysOk(reqId, authenticatedUsername).toPayload());
        } catch (IOException e) {
            sendRawFrame(Control.authErr(reqId, Control.OP_REPLACE_KEYS, "server-error",
                    "Failed to update keys.").toPayload());
        }
    }

    private void maybeQueueOfflineDm(Envelope.RoutingHeader header, byte[] payload) {
        String recipient = Envelope.getDmPeerFromRoomId(header.roomId(), header.from());
        if (recipient == null || !OfflineMailboxStore.isEligibleType(header.type())) {
            return;
        }
        if (server.getAccountStore().getPublicKeys(recipient) == null) {
            return;
        }
        try {
            OfflineMailboxStore.EnqueueResult result = server.getMailboxStore().enqueue(
                    header.from(), recipient, header.roomId(), header.type(), payload);
            switch (result.status()) {
                case QUEUED -> sendRawFrame(Control.mailboxQueued(
                        header.roomId(),
                        recipient,
                        header.type(),
                        result.item().expiresAtMs()).toPayload());
                case RECIPIENT_COUNT_LIMIT, RECIPIENT_BYTES_LIMIT, PAIR_COUNT_LIMIT ->
                        sendRawFrame(Control.error("mailbox-full", header.roomId()).toPayload());
                case UNSUPPORTED_TYPE, INVALID_DM -> {
                    // Ignored.
                }
            }
        } catch (IOException e) {
            sendRawFrame(Control.error("mailbox-error", header.roomId()).toPayload());
        }
    }

    private void handleReady(Control control) {
        String reqId = control.get("reqId");
        OfflineMailboxStore store = server.getMailboxStore();
        if (store == null) {
            sendRawFrame(Control.mailboxSyncStart(reqId, 0).toPayload());
            sendRawFrame(Control.mailboxSyncDone(reqId, 0).toPayload());
            return;
        }
        try {
            java.util.List<OfflineMailboxStore.MailboxItem> items =
                    store.getPendingForRecipient(authenticatedUsername);
            sendRawFrame(Control.mailboxSyncStart(reqId, items.size()).toPayload());
            for (OfflineMailboxStore.MailboxItem item : items) {
                byte[] metaPayload = Control.mailboxItem(
                        item.id(),
                        item.roomId(),
                        item.sender(),
                        item.type(),
                        item.enqueuedAtMs(),
                        item.expiresAtMs()).toPayload();
                sendRawFramePair(metaPayload, item.rawPayload());
            }
            sendRawFrame(Control.mailboxSyncDone(reqId, items.size()).toPayload());
        } catch (IOException e) {
            sendRawFrame(Control.error("mailbox-error", null).toPayload());
        }
    }

    private void handleMailboxAck(Control control) {
        String id = control.get("id");
        if (id == null || id.isBlank() || server.getMailboxStore() == null) {
            return;
        }
        try {
            boolean removed = server.getMailboxStore().acknowledge(authenticatedUsername, id);
            sendRawFrame(Control.mailboxAckOk(id, removed).toPayload());
        } catch (IOException e) {
            sendRawFrame(Control.error("mailbox-error", null).toPayload());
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

    /**
     * Atomically sends two consecutive frames under {@link #writeLock} so live room relays cannot
     * interleave between a {@code MAILBOX_ITEM} metadata frame and its {@code ENVELOPE} frame.
     */
    public void sendRawFramePair(byte[] firstPayload, byte[] secondPayload) {
        if (closed) {
            return;
        }
        synchronized (writeLock) {
            if (closed || out == null) {
                return;
            }
            try {
                FrameIO.writeFrame(out, firstPayload);
                FrameIO.writeFrame(out, secondPayload);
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
