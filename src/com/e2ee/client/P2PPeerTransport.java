package com.e2ee.client;

import com.e2ee.common.Envelope;
import com.e2ee.common.FrameIO;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Direct peer-to-peer TCP transport bypassing the central server (Spec 4.3).
 *
 * <p>Uses the exact same {@link FrameIO} binary framing and {@link E2eeSession} signed {@code hello}
 * handshake and hybrid-encrypted {@link Envelope} exchange as server mode.
 */
public final class P2PPeerTransport implements Closeable {

    public static final String HANDSHAKE_ROOM_ID = "p2p:handshake";
    private static final int CONNECT_TIMEOUT_MS = 5_000;

    public record PeerInfo(
            String userId,
            String displayName,
            String p2pRoomId,
            String remoteHost,
            int remotePort,
            boolean outgoing,
            long connectedAtMs) {
    }

    public interface Listener {
        default void onPeerConnected(PeerInfo peer) {
        }

        default void onPeerDisconnected(PeerInfo peer, String reason) {
        }

        default void onEnvelope(
                PeerInfo peer,
                Envelope envelope,
                byte[] rawPayload,
                E2eeSession.IncomingResult result) {
        }

        default void onEnvelopeSent(PeerInfo peer, Envelope envelope, byte[] rawPayload) {
        }

        default void onError(String message) {
        }
    }

    private final E2eeSession session;
    private final InetAddress bindAddress;
    private final int requestedPort;
    private final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<>();
    private final ConcurrentHashMap<Long, PeerConnection> allConnections = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, PeerConnection> peersByUserId = new ConcurrentHashMap<>();
    private final AtomicLong nextConnectionId = new AtomicLong(1L);

    private volatile boolean running;
    private ServerSocket serverSocket;
    private Thread acceptThread;
    private volatile int actualListenPort;

    public P2PPeerTransport(E2eeSession session, int listenPort) {
        this(session, null, listenPort);
    }

    public P2PPeerTransport(E2eeSession session, InetAddress bindAddress, int listenPort) {
        if (session == null) {
            throw new IllegalArgumentException("E2eeSession must not be null");
        }
        if (listenPort < 0 || listenPort > 65535) {
            throw new IllegalArgumentException("Invalid listen port: " + listenPort);
        }
        this.session = session;
        this.bindAddress = bindAddress;
        this.requestedPort = listenPort;
    }

    public void addListener(Listener listener) {
        if (listener != null) {
            listeners.addIfAbsent(listener);
        }
    }

    public void removeListener(Listener listener) {
        listeners.remove(listener);
    }

    public boolean isRunning() {
        return running;
    }

    public int getListenPort() {
        return actualListenPort;
    }

    public synchronized int start() throws IOException {
        if (running) {
            return actualListenPort;
        }
        ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        ss.bind(bindAddress == null
                ? new InetSocketAddress(requestedPort)
                : new InetSocketAddress(bindAddress, requestedPort));
        this.serverSocket = ss;
        this.actualListenPort = ss.getLocalPort();
        this.running = true;

        acceptThread = new Thread(this::acceptLoop, "e2ee-p2p-accept-" + actualListenPort);
        acceptThread.setDaemon(true);
        acceptThread.start();
        return actualListenPort;
    }

    /**
     * Dials a remote peer over TCP and initiates the local signed {@code hello} handshake.
     * Returns a future completing with {@link PeerInfo} once the peer's signed {@code hello} is
     * verified.
     */
    public CompletableFuture<PeerInfo> connectToPeer(String host, int port) throws IOException {
        if (!running) {
            throw new IOException("P2P transport is not running");
        }
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Peer host must not be blank");
        }
        if (port <= 0 || port > 65535) {
            throw new IllegalArgumentException("Invalid peer port: " + port);
        }

        Socket socket = new Socket();
        socket.connect(new InetSocketAddress(host.trim(), port), CONNECT_TIMEOUT_MS);
        socket.setTcpNoDelay(true);
        PeerConnection conn = registerConnection(socket, true);
        return conn.handshakeFuture;
    }

    public boolean isPeerConnected(String peerUserId) {
        if (peerUserId == null) {
            return false;
        }
        PeerConnection conn = peersByUserId.get(peerUserId);
        return conn != null && conn.isOpen();
    }

    public PeerInfo getPeer(String peerUserId) {
        if (peerUserId == null) {
            return null;
        }
        PeerConnection conn = peersByUserId.get(peerUserId);
        return conn != null ? conn.peerInfo : null;
    }

    public List<PeerInfo> getConnectedPeers() {
        List<PeerInfo> list = new ArrayList<>();
        for (PeerConnection conn : peersByUserId.values()) {
            PeerInfo info = conn.peerInfo;
            if (info != null && conn.isOpen()) {
                list.add(info);
            }
        }
        list.sort(Comparator.comparing(PeerInfo::userId));
        return List.copyOf(list);
    }

    public void sendEnvelopeToPeer(String peerUserId, Envelope envelope) throws IOException {
        if (peerUserId == null || envelope == null) {
            throw new IllegalArgumentException("Peer and envelope must not be null");
        }
        PeerConnection conn = peersByUserId.get(peerUserId);
        if (conn == null || !conn.isOpen()) {
            throw new IOException("Peer '" + peerUserId + "' is not connected over P2P");
        }
        byte[] payload = envelope.toPayload();
        conn.sendPayload(payload);
        PeerInfo info = conn.peerInfo;
        if (info != null) {
            for (Listener listener : listeners) {
                listener.onEnvelopeSent(info, envelope, payload);
            }
        }
    }

    public void sendHelloToPeer(String peerUserId, String roomId)
            throws GeneralSecurityException, IOException {
        Envelope hello = session.createHello(roomId);
        sendEnvelopeToPeer(peerUserId, hello);
    }

    public void disconnectPeer(String peerUserId) {
        if (peerUserId == null) {
            return;
        }
        PeerConnection conn = peersByUserId.remove(peerUserId);
        if (conn != null) {
            conn.close("Disconnected");
        }
    }

    @Override
    public synchronized void close() {
        running = false;
        ServerSocket ss = serverSocket;
        serverSocket = null;
        if (ss != null) {
            try {
                ss.close();
            } catch (IOException ignored) {
                // Best-effort close.
            }
        }
        if (acceptThread != null) {
            acceptThread.interrupt();
            acceptThread = null;
        }
        for (PeerConnection conn : allConnections.values()) {
            conn.close("P2P transport stopped");
        }
        allConnections.clear();
        peersByUserId.clear();
    }

    private void acceptLoop() {
        while (running) {
            ServerSocket ss = serverSocket;
            if (ss == null || ss.isClosed()) {
                break;
            }
            try {
                Socket accepted = ss.accept();
                accepted.setTcpNoDelay(true);
                registerConnection(accepted, false);
            } catch (IOException ex) {
                if (running) {
                    notifyError("P2P accept error: " + ex.getMessage());
                }
                break;
            }
        }
    }

    private PeerConnection registerConnection(Socket socket, boolean outgoing) throws IOException {
        long id = nextConnectionId.getAndIncrement();
        PeerConnection conn = new PeerConnection(id, socket, outgoing);
        allConnections.put(id, conn);
        conn.start();
        return conn;
    }

    private void notifyPeerConnected(PeerInfo peer) {
        for (Listener listener : listeners) {
            listener.onPeerConnected(peer);
        }
    }

    private void notifyPeerDisconnected(PeerInfo peer, String reason) {
        for (Listener listener : listeners) {
            listener.onPeerDisconnected(peer, reason);
        }
    }

    private void notifyEnvelope(
            PeerInfo peer,
            Envelope envelope,
            byte[] payload,
            E2eeSession.IncomingResult result) {
        for (Listener listener : listeners) {
            listener.onEnvelope(peer, envelope, payload, result);
        }
    }

    private void notifyError(String message) {
        for (Listener listener : listeners) {
            listener.onError(message);
        }
    }

    private final class PeerConnection {

        private final long id;
        private final Socket socket;
        private final boolean outgoing;
        private final OutputStream out;
        private final InputStream in;
        private final Object writeLock = new Object();
        private final CompletableFuture<PeerInfo> handshakeFuture = new CompletableFuture<>();
        private final Thread readerThread;

        private volatile boolean closed;
        private volatile boolean sentInitialHello;
        private volatile PeerInfo peerInfo;

        PeerConnection(long id, Socket socket, boolean outgoing) throws IOException {
            this.id = id;
            this.socket = socket;
            this.outgoing = outgoing;
            this.out = socket.getOutputStream();
            this.in = socket.getInputStream();
            this.readerThread = new Thread(this::runLoop, "e2ee-p2p-peer-" + id);
            this.readerThread.setDaemon(true);
        }

        void start() {
            readerThread.start();
        }

        boolean isOpen() {
            return !closed && !socket.isClosed();
        }

        void sendPayload(byte[] payload) throws IOException {
            synchronized (writeLock) {
                if (!isOpen()) {
                    throw new IOException("P2P peer socket closed");
                }
                FrameIO.writeFrame(out, payload);
            }
        }

        void runLoop() {
            String closeReason = "Peer closed connection";
            try {
                Envelope initialHello = session.createHello(HANDSHAKE_ROOM_ID);
                byte[] helloBytes = initialHello.toPayload();
                sendPayload(helloBytes);
                sentInitialHello = true;

                while (running && !closed) {
                    byte[] payload = FrameIO.readFrame(in);
                    if (payload == null) {
                        break;
                    }
                    if (payload.length == 0 || payload[0] != FrameIO.FRAME_ENVELOPE) {
                        continue;
                    }
                    Envelope envelope;
                    try {
                        envelope = Envelope.fromPayload(payload);
                    } catch (IOException malformed) {
                        continue;
                    }
                    handleIncomingEnvelope(envelope, payload);
                }
            } catch (IOException ex) {
                closeReason = ex.getMessage() != null ? ex.getMessage() : "I/O error";
            } catch (GeneralSecurityException ex) {
                closeReason = "Crypto handshake error: " + ex.getMessage();
            } finally {
                close(closeReason);
            }
        }

        private void handleIncomingEnvelope(Envelope envelope, byte[] payload) {
            if ("hello".equals(envelope.getType())) {
                E2eeSession.IncomingResult result = session.processIncoming(envelope);
                if (result instanceof E2eeSession.PeerPinned pinned) {
                    PeerInfo info = ensureBoundToPeer(pinned.userId(), pinned.displayName(), true);
                    notifyEnvelope(info, envelope, payload, result);
                    maybeReplyHello(envelope, pinned.shouldReplyHello());
                } else if (result instanceof E2eeSession.PeerAlreadyPinned existing) {
                    PeerInfo info = ensureBoundToPeer(existing.userId(), existing.displayName(), true);
                    notifyEnvelope(info, envelope, payload, result);
                    maybeReplyHello(envelope, existing.shouldReplyHello());
                } else if (result instanceof E2eeSession.KeyChanged changed) {
                    String peerId = changed.event().userId();
                    handshakeFuture.completeExceptionally(
                            new SecurityException("Key changed for P2P peer '" + peerId + "'"));
                    PeerInfo info = ensureBoundToPeer(peerId, changed.event().displayName(), false);
                    notifyEnvelope(info, envelope, payload, result);
                } else {
                    notifyEnvelope(peerInfo, envelope, payload, result);
                }
                return;
            }

            PeerInfo bound = peerInfo;
            if (bound == null) {
                // Drop non-hello frames arriving before a signed hello completes.
                return;
            }
            if (!Objects.equals(bound.userId(), envelope.getFrom())) {
                // Drop frames attempting to spoof another sender over this peer socket.
                return;
            }
            E2eeSession.IncomingResult result = session.processIncoming(envelope);
            notifyEnvelope(bound, envelope, payload, result);
        }

        private PeerInfo ensureBoundToPeer(
                String peerUserId, String displayName, boolean completeHandshake) {
            PeerInfo existingInfo = this.peerInfo;
            if (existingInfo != null) {
                return existingInfo;
            }
            String p2pRoomId = Envelope.getP2pRoomId(session.getUserId(), peerUserId);
            String host = socket.getInetAddress() != null
                    ? socket.getInetAddress().getHostAddress()
                    : "";
            PeerInfo created = new PeerInfo(
                    peerUserId,
                    displayName,
                    p2pRoomId,
                    host,
                    socket.getPort(),
                    outgoing,
                    System.currentTimeMillis());
            this.peerInfo = created;

            boolean replacedDuplicate = false;
            PeerConnection prior = peersByUserId.put(peerUserId, this);
            if (prior != null && prior != this) {
                // Deterministic tie-break when both sides dial simultaneously: if both have
                // opposite direction, keep the connection initiated by the smaller userId.
                if (prior.outgoing != this.outgoing) {
                    boolean keepOutgoing = session.getUserId().compareTo(peerUserId) < 0;
                    if (prior.outgoing == keepOutgoing && prior.isOpen()) {
                        peersByUserId.put(peerUserId, prior);
                        if (completeHandshake) {
                            handshakeFuture.complete(prior.peerInfo);
                        }
                        close("Replaced by tie-broken P2P connection");
                        return prior.peerInfo;
                    }
                }
                replacedDuplicate = true;
                prior.close("Superseded by newer P2P connection");
            }

            if (completeHandshake) {
                handshakeFuture.complete(created);
            }
            if (!replacedDuplicate) {
                notifyPeerConnected(created);
            }
            return created;
        }

        private void maybeReplyHello(Envelope incomingHello, boolean shouldReply) {
            if (!shouldReply) {
                return;
            }
            // Initial handshake hello was already sent on TCP open; only reply for non-initial rooms.
            if (sentInitialHello && HANDSHAKE_ROOM_ID.equals(incomingHello.getRoomId())) {
                return;
            }
            try {
                Envelope reply = session.createHello(incomingHello.getRoomId());
                sendPayload(reply.toPayload());
            } catch (GeneralSecurityException | IOException ignored) {
                // Best-effort hello reply.
            }
        }

        void close(String reason) {
            if (closed) {
                return;
            }
            closed = true;
            allConnections.remove(id, this);
            PeerInfo info = this.peerInfo;
            boolean wasActiveForUser = false;
            if (info != null) {
                wasActiveForUser = peersByUserId.remove(info.userId(), this);
            }
            if (!handshakeFuture.isDone()) {
                handshakeFuture.completeExceptionally(new IOException(reason));
            }
            try {
                socket.close();
            } catch (IOException ignored) {
                // Best-effort socket close.
            }
            if (wasActiveForUser && info != null) {
                notifyPeerDisconnected(info, reason);
            }
        }
    }
}
