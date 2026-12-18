package com.e2ee.client;

import com.e2ee.common.Control;
import com.e2ee.common.Envelope;
import com.e2ee.common.FrameIO;
import com.e2ee.common.TlsSocketFactory;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.util.Collections;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * TCP client managing a single reader/reconnect thread, thread-safe frame writes,
 * listener callbacks, and auto-reconnect backoff (1, 2, 4, 8, then 15 seconds).
 */
public final class ChatClient implements Closeable {

    public static final long[] DEFAULT_RECONNECT_BACKOFF_MS = {
        1_000L, 2_000L, 4_000L, 8_000L, 15_000L
    };
    private static final int CONNECT_TIMEOUT_MS = 5_000;
    private static final long LOOKUP_TIMEOUT_MS = 10_000L;

    private final String host;
    private final int port;
    private final String displayName;
    private final long[] reconnectBackoffMs;
    private final TlsSocketFactory.ClientTlsConfig tlsConfig;
    private final CopyOnWriteArrayList<ChatClientListener> listeners = new CopyOnWriteArrayList<>();
    private final Set<String> joinedRooms = ConcurrentHashMap.newKeySet();
    private final ConcurrentHashMap<String, CompletableFuture<AuthClient.DirectoryKeys>> pendingLookups =
            new ConcurrentHashMap<>();
    private final Object writeLock = new Object();

    private volatile String authToken;
    private volatile boolean running;
    private volatile boolean connected;
    private volatile boolean autoReconnect = true;
    private volatile Socket socket;
    private OutputStream out;
    private Thread ioThread;

    public ChatClient(String host, int port, String displayName) {
        this(host, port, displayName, DEFAULT_RECONNECT_BACKOFF_MS,
                TlsSocketFactory.ClientTlsConfig.disabled());
    }

    public ChatClient(String host, int port, String displayName, String authToken) {
        this(host, port, displayName, DEFAULT_RECONNECT_BACKOFF_MS,
                TlsSocketFactory.ClientTlsConfig.disabled());
        this.authToken = authToken;
    }

    public ChatClient(
            String host,
            int port,
            String displayName,
            String authToken,
            TlsSocketFactory.ClientTlsConfig tlsConfig) {
        this(host, port, displayName, DEFAULT_RECONNECT_BACKOFF_MS, tlsConfig);
        this.authToken = authToken;
    }

    public ChatClient(String host, int port, String displayName, long[] reconnectBackoffMs) {
        this(host, port, displayName, reconnectBackoffMs, TlsSocketFactory.ClientTlsConfig.disabled());
    }

    public ChatClient(
            String host,
            int port,
            String displayName,
            long[] reconnectBackoffMs,
            TlsSocketFactory.ClientTlsConfig tlsConfig) {
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Host must not be blank");
        }
        if (port <= 0 || port > 65535) {
            throw new IllegalArgumentException("Invalid port: " + port);
        }
        if (!Envelope.isValidIdentifier(displayName)) {
            throw new IllegalArgumentException("Invalid display name");
        }
        if (reconnectBackoffMs == null || reconnectBackoffMs.length == 0) {
            throw new IllegalArgumentException("Reconnect backoff schedule must not be empty");
        }
        this.host = host.trim();
        this.port = port;
        this.displayName = displayName.trim();
        this.reconnectBackoffMs = reconnectBackoffMs.clone();
        this.tlsConfig = tlsConfig == null
                ? TlsSocketFactory.ClientTlsConfig.disabled()
                : tlsConfig;
    }

    public TlsSocketFactory.ClientTlsConfig getTlsConfig() {
        return tlsConfig;
    }

    public String getHost() {
        return host;
    }

    public int getPort() {
        return port;
    }

    public String getDisplayName() {
        return displayName;
    }

    public boolean isConnected() {
        return connected;
    }

    public void setAutoReconnect(boolean autoReconnect) {
        this.autoReconnect = autoReconnect;
    }

    public String getAuthToken() {
        return authToken;
    }

    public void setAuthToken(String authToken) {
        this.authToken = authToken;
    }

    public void logoutAndDisconnect() {
        String token = this.authToken;
        if (connected && token != null && !token.isBlank()) {
            try {
                sendControl(Control.logout(null, token));
            } catch (IOException ignored) {
                // Best-effort logout before closing socket.
            }
        }
        disconnect();
    }

    public void addListener(ChatClientListener listener) {
        if (listener != null) {
            listeners.addIfAbsent(listener);
        }
    }

    public void removeListener(ChatClientListener listener) {
        listeners.remove(listener);
    }

    public synchronized void connect() {
        if (running) {
            return;
        }
        running = true;
        ioThread = new Thread(this::connectionLoop, "e2ee-client-io");
        ioThread.setDaemon(true);
        ioThread.start();
    }

    public void joinRoom(String roomId) throws IOException {
        if (!Envelope.isValidRoomId(roomId)) {
            throw new IllegalArgumentException("Invalid roomId: " + roomId);
        }
        joinedRooms.add(roomId);
        if (connected) {
            sendControl(Control.join(roomId, displayName));
        }
    }

    public void leaveRoom(String roomId) throws IOException {
        if (roomId == null) {
            return;
        }
        joinedRooms.remove(roomId);
        if (connected) {
            sendControl(Control.leave(roomId));
        }
    }

    public Set<String> getJoinedRooms() {
        return Collections.unmodifiableSet(Set.copyOf(joinedRooms));
    }

    /**
     * Queries the server's key directory over the active authenticated socket so it does not open
     * a second socket that would replace the active session.
     */
    public AuthClient.DirectoryKeys lookupKeys(String targetUsername) throws IOException {
        if (!connected) {
            throw new IOException("Unable to reach server (not connected).");
        }
        String reqId = UUID.randomUUID().toString();
        CompletableFuture<AuthClient.DirectoryKeys> future = new CompletableFuture<>();
        pendingLookups.put(reqId, future);
        try {
            sendControl(Control.lookupKeys(reqId, targetUsername));
            return future.get(LOOKUP_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            throw new IOException("Directory lookup timed out.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Directory lookup interrupted.");
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException io) {
                throw io;
            }
            throw new IOException(cause != null ? cause.getMessage() : "Directory lookup failed.", cause);
        } finally {
            pendingLookups.remove(reqId, future);
        }
    }

    public void sendControl(Control control) throws IOException {
        sendRawFrame(control.toPayload());
    }

    public void sendEnvelope(Envelope envelope) throws IOException {
        byte[] payload = envelope.toPayload();
        sendRawFrame(payload);
        for (ChatClientListener listener : listeners) {
            listener.onEnvelopeSent(envelope, payload);
        }
    }

    public void sendRawFrame(byte[] payload) throws IOException {
        synchronized (writeLock) {
            if (!connected || out == null) {
                throw new IOException("Client is not connected");
            }
            FrameIO.writeFrame(out, payload);
        }
    }

    public synchronized void disconnect() {
        running = false;
        connected = false;
        closeCurrentSocket();
        if (ioThread != null) {
            ioThread.interrupt();
        }
    }

    @Override
    public void close() {
        disconnect();
    }

    private void connectionLoop() {
        int attempt = 0;
        while (running) {
            String disconnectReason = "Connection closed";
            try {
                Socket s = TlsSocketFactory.createClientSocket(
                        host, port, CONNECT_TIMEOUT_MS, tlsConfig);

                synchronized (writeLock) {
                    if (!running) {
                        s.close();
                        break;
                    }
                    this.socket = s;
                    this.out = s.getOutputStream();
                    this.connected = true;
                }

                attempt = 0;
                InputStream in = s.getInputStream();
                if (authToken != null && !authToken.isBlank()) {
                    if (!performSocketAuth(in)) {
                        break;
                    }
                }
                // Rejoin tracked rooms before notifying listeners so initial hellos never precede JOIN.
                rejoinTrackedRooms();
                notifyConnected();

                while (running) {
                    byte[] payload = FrameIO.readFrame(in);
                    if (payload == null) {
                        disconnectReason = "Server closed connection";
                        break;
                    }
                    dispatchPayload(payload);
                }
            } catch (IOException e) {
                disconnectReason = e.getMessage() != null ? e.getMessage() : "I/O error";
            } finally {
                connected = false;
                closeCurrentSocket();
            }

            if (!running) {
                notifyDisconnected("Disconnected");
                break;
            }

            notifyDisconnected(disconnectReason);
            if (!autoReconnect) {
                break;
            }

            int idx = Math.min(attempt, reconnectBackoffMs.length - 1);
            long delayMs = reconnectBackoffMs[idx];
            attempt++;
            notifyReconnecting(attempt, delayMs);

            try {
                Thread.sleep(delayMs);
            } catch (InterruptedException e) {
                if (!running) {
                    break;
                }
            }
        }
    }

    private boolean performSocketAuth(InputStream in) throws IOException {
        sendControl(Control.auth(null, authToken));
        byte[] payload = FrameIO.readFrame(in);
        if (payload == null) {
            throw new IOException("Server closed connection during AUTH");
        }
        Control resp = Control.fromPayload(payload);
        if (Control.OP_AUTH_OK.equals(resp.getOp())) {
            return true;
        }
        autoReconnect = false;
        running = false;
        for (ChatClientListener listener : listeners) {
            listener.onControl(resp);
        }
        String errMsg = resp.get("message") != null ? resp.get("message") : resp.get("reason");
        notifyError("Authentication failed: " + errMsg);
        return false;
    }

    private void rejoinTrackedRooms() {
        for (String roomId : joinedRooms) {
            try {
                sendControl(Control.join(roomId, displayName));
            } catch (IOException e) {
                notifyError("Failed to rejoin room " + roomId + ": " + e.getMessage());
            }
        }
    }

    private void dispatchPayload(byte[] payload) {
        if (payload.length == 0) {
            return;
        }
        byte kind = payload[0];
        if (kind == FrameIO.FRAME_CONTROL) {
            try {
                Control control = Control.fromPayload(payload);
                String op = control.getOp();
                String reqId = control.get("reqId");
                if (reqId != null && !reqId.isBlank()) {
                    CompletableFuture<AuthClient.DirectoryKeys> lookup = pendingLookups.remove(reqId);
                    if (lookup != null) {
                        if (Control.OP_LOOKUP_KEYS_OK.equals(op)) {
                            lookup.complete(new AuthClient.DirectoryKeys(
                                    control.get("username"),
                                    control.get("rsaPublicKey"),
                                    control.get("ecdsaPublicKey")));
                            return;
                        }
                        if (Control.OP_AUTH_ERR.equals(op)) {
                            lookup.completeExceptionally(new AuthClient.AuthException(
                                    control.get("reason"), control.get("message")));
                            return;
                        }
                    }
                }
                if (Control.OP_ERROR.equals(op)
                        && "replaced".equals(control.get("reason"))) {
                    autoReconnect = false;
                    running = false;
                }
                for (ChatClientListener listener : listeners) {
                    listener.onControl(control);
                }
            } catch (IOException ignored) {
                // Drop malformed control frames silently.
            }
        } else if (kind == FrameIO.FRAME_ENVELOPE) {
            try {
                Envelope envelope = Envelope.fromPayload(payload);
                for (ChatClientListener listener : listeners) {
                    listener.onEnvelope(envelope, payload);
                }
            } catch (IOException ignored) {
                // Drop malformed envelope frames silently.
            }
        }
    }

    private void closeCurrentSocket() {
        synchronized (writeLock) {
            connected = false;
            out = null;
            Socket s = socket;
            socket = null;
            if (s != null) {
                try {
                    s.close();
                } catch (IOException ignored) {
                    // Best-effort close.
                }
            }
        }
        failPendingLookups("Disconnected from server.");
    }

    private void failPendingLookups(String message) {
        if (pendingLookups.isEmpty()) {
            return;
        }
        IOException err = new IOException(message);
        for (String key : pendingLookups.keySet()) {
            CompletableFuture<AuthClient.DirectoryKeys> f = pendingLookups.remove(key);
            if (f != null) {
                f.completeExceptionally(err);
            }
        }
    }

    private void notifyConnected() {
        for (ChatClientListener listener : listeners) {
            listener.onConnected();
        }
    }

    private void notifyDisconnected(String reason) {
        for (ChatClientListener listener : listeners) {
            listener.onDisconnected(reason);
        }
    }

    private void notifyReconnecting(int attempt, long delayMs) {
        for (ChatClientListener listener : listeners) {
            listener.onReconnecting(attempt, delayMs);
        }
    }

    private void notifyError(String message) {
        for (ChatClientListener listener : listeners) {
            listener.onError(message);
        }
    }
}
