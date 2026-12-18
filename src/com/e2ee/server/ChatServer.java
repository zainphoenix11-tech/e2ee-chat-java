package com.e2ee.server;

import com.e2ee.common.Control;

import java.io.Closeable;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Path;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/**
 * Pure JDK TCP blind-relay server using a {@link ServerSocket} accept loop and
 * an {@link ExecutorService} for concurrent {@link ClientHandler} connections.
 */
public final class ChatServer implements Closeable {

    public static final int DEFAULT_PORT = 9090;
    public static final long DEFAULT_AUTH_TIMEOUT_MS = 5_000L;

    private final int requestedPort;
    private final boolean authRequired;
    private final long authTimeoutMs;
    private final LongSupplier clock;
    private final AccountStore accountStore;
    private final SessionStore sessionStore;
    private final AuthRateLimiter rateLimiter;
    private final OfflineMailboxStore mailboxStore;
    private final RoomRegistry registry = new RoomRegistry();
    private final ExecutorService executor = Executors.newCachedThreadPool(runnable -> {
        Thread t = new Thread(runnable, "e2ee-server-worker");
        t.setDaemon(true);
        return t;
    });
    private final Set<ClientHandler> handlers = ConcurrentHashMap.newKeySet();
    private final ConcurrentHashMap<String, ClientHandler> activeConnections = new ConcurrentHashMap<>();
    private final AtomicLong nextConnectionId = new AtomicLong(1);

    private volatile ServerSocket serverSocket;
    private volatile boolean running;
    private Thread acceptThread;

    /**
     * Unauthenticated relay constructor retained for Phase J1/J2 socket tests.
     */
    public ChatServer(int port) {
        this.requestedPort = port;
        this.authRequired = false;
        this.authTimeoutMs = DEFAULT_AUTH_TIMEOUT_MS;
        this.clock = System::currentTimeMillis;
        this.accountStore = null;
        this.sessionStore = null;
        this.rateLimiter = null;
        this.mailboxStore = null;
    }

    /**
     * Full account-authenticated server backed by {@code dataDir} (e.g. {@code server-data/}).
     */
    public ChatServer(int port, Path dataDir) throws IOException {
        this(port, dataDir, System::currentTimeMillis, DEFAULT_AUTH_TIMEOUT_MS);
    }

    /**
     * Account-authenticated server with injectable clock and auth timeout (for tests).
     */
    public ChatServer(int port, Path dataDir, LongSupplier clock, long authTimeoutMs) throws IOException {
        this.requestedPort = port;
        this.authRequired = true;
        this.authTimeoutMs = authTimeoutMs;
        this.clock = clock == null ? System::currentTimeMillis : clock;
        this.accountStore = new AccountStore(dataDir);
        this.sessionStore = new SessionStore(this.clock, SessionStore.DEFAULT_TTL_MS);
        this.rateLimiter = new AuthRateLimiter(this.clock);
        this.mailboxStore = new OfflineMailboxStore(
                dataDir, this.clock, OfflineMailboxStore.DEFAULT_EXPIRY_MS);
    }

    /**
     * Binds the listening {@link ServerSocket} synchronously (supports port 0 for tests).
     */
    public synchronized void bind() throws IOException {
        if (serverSocket != null) {
            return;
        }
        serverSocket = new ServerSocket(requestedPort);
        running = true;
    }

    public int getPort() {
        ServerSocket ss = serverSocket;
        return ss == null ? -1 : ss.getLocalPort();
    }

    public RoomRegistry getRegistry() {
        return registry;
    }

    public boolean isAuthRequired() {
        return authRequired;
    }

    public long getAuthTimeoutMs() {
        return authTimeoutMs;
    }

    public LongSupplier getClock() {
        return clock;
    }

    public AccountStore getAccountStore() {
        return accountStore;
    }

    public SessionStore getSessionStore() {
        return sessionStore;
    }

    public AuthRateLimiter getRateLimiter() {
        return rateLimiter;
    }

    public OfflineMailboxStore getMailboxStore() {
        return mailboxStore;
    }

    /**
     * Enforces one active authenticated connection per canonical username, closing any older
     * connection after sending a {@code "replaced"} error frame.
     */
    void registerActiveConnection(String canonicalUsername, ClientHandler handler) {
        ClientHandler previous = activeConnections.put(canonicalUsername, handler);
        if (previous != null && previous != handler) {
            previous.sendRawFrame(Control.error("replaced", null).toPayload());
            previous.close();
        }
    }

    /**
     * Binds if needed and runs the accept loop on the calling thread until closed.
     */
    public void start() throws IOException {
        bind();
        acceptLoop();
    }

    /**
     * Binds synchronously and runs the accept loop on a dedicated background daemon thread.
     */
    public synchronized void startBackground() throws IOException {
        bind();
        if (acceptThread != null) {
            return;
        }
        acceptThread = new Thread(this::acceptLoop, "e2ee-server-accept-" + getPort());
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    private void acceptLoop() {
        ServerSocket ss = serverSocket;
        while (running && ss != null && !ss.isClosed()) {
            try {
                Socket clientSocket = ss.accept();
                clientSocket.setTcpNoDelay(true);
                ClientHandler handler = new ClientHandler(
                        nextConnectionId.getAndIncrement(), clientSocket, registry, this);
                handlers.add(handler);
                executor.execute(handler);
            } catch (IOException e) {
                if (!running || ss.isClosed()) {
                    break;
                }
            }
        }
    }

    void unregisterHandler(ClientHandler handler) {
        handlers.remove(handler);
        String username = handler.getAuthenticatedUsername();
        if (username != null) {
            activeConnections.remove(username, handler);
        }
    }

    @Override
    public void close() {
        running = false;
        ServerSocket ss = serverSocket;
        if (ss != null) {
            try {
                ss.close();
            } catch (IOException ignored) {
                // Best-effort close.
            }
        }
        for (ClientHandler handler : handlers) {
            handler.close();
        }
        handlers.clear();
        activeConnections.clear();
        executor.shutdownNow();
    }

    public static void main(String[] args) throws IOException {
        int port = DEFAULT_PORT;
        if (args.length > 0) {
            port = Integer.parseInt(args[0]);
        }
        ChatServer server = new ChatServer(port, Path.of("server-data"));
        server.bind();
        System.out.println("ChatServer listening on port " + server.getPort() + " (account auth enabled)");
        Runtime.getRuntime().addShutdownHook(new Thread(server::close, "e2ee-server-shutdown"));
        server.acceptLoop();
    }
}
