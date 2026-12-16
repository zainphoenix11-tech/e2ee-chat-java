package com.e2ee.server;

import java.io.Closeable;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Pure JDK TCP blind-relay server using a {@link ServerSocket} accept loop and
 * an {@link ExecutorService} for concurrent {@link ClientHandler} connections.
 */
public final class ChatServer implements Closeable {

    public static final int DEFAULT_PORT = 9090;

    private final int requestedPort;
    private final RoomRegistry registry = new RoomRegistry();
    private final ExecutorService executor = Executors.newCachedThreadPool(runnable -> {
        Thread t = new Thread(runnable, "e2ee-server-worker");
        t.setDaemon(true);
        return t;
    });
    private final Set<ClientHandler> handlers = ConcurrentHashMap.newKeySet();
    private final AtomicLong nextConnectionId = new AtomicLong(1);

    private volatile ServerSocket serverSocket;
    private volatile boolean running;
    private Thread acceptThread;

    public ChatServer(int port) {
        this.requestedPort = port;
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
        executor.shutdownNow();
    }

    public static void main(String[] args) throws IOException {
        int port = DEFAULT_PORT;
        if (args.length > 0) {
            port = Integer.parseInt(args[0]);
        }
        ChatServer server = new ChatServer(port);
        server.bind();
        System.out.println("ChatServer listening on port " + server.getPort());
        Runtime.getRuntime().addShutdownHook(new Thread(server::close, "e2ee-server-shutdown"));
        server.acceptLoop();
    }
}
