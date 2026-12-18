package com.e2ee.client;

import com.e2ee.common.Envelope;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.net.SocketAddress;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * UDP multicast peer discovery for P2P LAN mode (Spec 4.3).
 *
 * <p>Broadcasts ECDSA-signed {@code hello} announcements to {@code 230.0.0.1:45678} containing the
 * peer's identity keys and direct TCP listening port. Announcements are verified by signature
 * before parsing/trusting the announced RSA key.
 */
public final class LanDiscovery implements Closeable {

    public static final String DEFAULT_GROUP = "230.0.0.1";
    public static final int DEFAULT_PORT = 45678;
    public static final int MAX_PACKET_BYTES = 4096;
    public static final long ANNOUNCE_INTERVAL_MS = 2_000L;
    public static final long PEER_TTL_MS = 12_000L;
    public static final long MAX_CLOCK_SKEW_MS = 5 * 60_000L;

    private static final byte[] MAGIC = { 'E', '2', 'E', 'E', 'L', 'A', 'N', 1 };

    public record Announcement(
            String userId,
            String displayName,
            int tcpPort,
            long ts,
            PublicKey rsaPublicKey,
            PublicKey ecdsaPublicKey,
            byte[] rsaSpki,
            byte[] ecdsaSpki,
            byte[] sig) {

        public Announcement {
            rsaSpki = rsaSpki.clone();
            ecdsaSpki = ecdsaSpki.clone();
            sig = sig.clone();
        }

        @Override
        public byte[] rsaSpki() {
            return rsaSpki.clone();
        }

        @Override
        public byte[] ecdsaSpki() {
            return ecdsaSpki.clone();
        }

        @Override
        public byte[] sig() {
            return sig.clone();
        }
    }

    public record DiscoveredPeer(
            String userId,
            String displayName,
            String host,
            int tcpPort,
            PublicKey rsaPublicKey,
            PublicKey ecdsaPublicKey,
            byte[] rsaSpki,
            byte[] ecdsaSpki,
            long lastSeenMs) {

        public DiscoveredPeer {
            rsaSpki = rsaSpki.clone();
            ecdsaSpki = ecdsaSpki.clone();
        }

        @Override
        public byte[] rsaSpki() {
            return rsaSpki.clone();
        }

        @Override
        public byte[] ecdsaSpki() {
            return ecdsaSpki.clone();
        }

        public String key() {
            return userId + "@" + host + ":" + tcpPort;
        }
    }

    public interface Listener {
        default void onPeersUpdated(List<DiscoveredPeer> peers) {
        }

        default void onDiscoveryStatus(String message, boolean multicastActive) {
        }
    }

    private final String multicastGroup;
    private final int multicastPort;
    private final String selfUserId;
    private final String selfDisplayName;
    private final PublicKey rsaPublicKey;
    private final PublicKey ecdsaPublicKey;
    private final PrivateKey signingPrivateKey;
    private final byte[] selfEcdsaSpki;
    private final int tcpListenPort;
    private final LongSupplier clock;

    private final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<>();
    private final ConcurrentHashMap<String, DiscoveredPeer> peers = new ConcurrentHashMap<>();
    private final Object sendLock = new Object();

    private volatile boolean running;
    private volatile boolean multicastActive;
    private MulticastSocket recvSocket;
    private MulticastSocket sendSocket;
    private InetAddress groupAddress;
    private SocketAddress groupSockAddr;
    private List<NetworkInterface> joinedInterfaces = List.of();
    private Thread recvThread;
    private ScheduledExecutorService announcer;

    public LanDiscovery(
            String selfUserId,
            String selfDisplayName,
            KeyPair rsaKeyPair,
            KeyPair ecdsaKeyPair,
            int tcpListenPort) {
        this(
                DEFAULT_GROUP,
                DEFAULT_PORT,
                selfUserId,
                selfDisplayName,
                rsaKeyPair,
                ecdsaKeyPair,
                tcpListenPort,
                System::currentTimeMillis);
    }

    public LanDiscovery(
            String multicastGroup,
            int multicastPort,
            String selfUserId,
            String selfDisplayName,
            KeyPair rsaKeyPair,
            KeyPair ecdsaKeyPair,
            int tcpListenPort,
            LongSupplier clock) {
        if (multicastGroup == null || multicastGroup.isBlank()) {
            throw new IllegalArgumentException("Multicast group must not be blank");
        }
        if (multicastPort <= 0 || multicastPort > 65535) {
            throw new IllegalArgumentException("Invalid multicast port: " + multicastPort);
        }
        if (!Envelope.isValidIdentifier(selfUserId)) {
            throw new IllegalArgumentException("Invalid selfUserId");
        }
        if (rsaKeyPair == null || ecdsaKeyPair == null) {
            throw new IllegalArgumentException("Key pairs must not be null");
        }
        if (tcpListenPort <= 0 || tcpListenPort > 65535) {
            throw new IllegalArgumentException("Invalid TCP listen port: " + tcpListenPort);
        }
        this.multicastGroup = multicastGroup.trim();
        this.multicastPort = multicastPort;
        this.selfUserId = selfUserId.trim();
        this.selfDisplayName = (selfDisplayName == null || selfDisplayName.isBlank())
                ? this.selfUserId
                : selfDisplayName.trim();
        this.rsaPublicKey = rsaKeyPair.getPublic();
        this.ecdsaPublicKey = ecdsaKeyPair.getPublic();
        this.signingPrivateKey = ecdsaKeyPair.getPrivate();
        this.selfEcdsaSpki = Signing.encodePublicKey(this.ecdsaPublicKey);
        this.tcpListenPort = tcpListenPort;
        this.clock = clock == null ? System::currentTimeMillis : clock;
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

    public boolean isMulticastActive() {
        return multicastActive;
    }

    public List<DiscoveredPeer> getDiscoveredPeers() {
        List<DiscoveredPeer> list = new ArrayList<>(peers.values());
        list.sort(Comparator.comparing(DiscoveredPeer::userId).thenComparing(DiscoveredPeer::host));
        return List.copyOf(list);
    }

    public synchronized void start() {
        if (running) {
            return;
        }
        running = true;
        try {
            groupAddress = InetAddress.getByName(multicastGroup);
            if (!groupAddress.isMulticastAddress()) {
                throw new IOException("Address is not a multicast group: " + multicastGroup);
            }
            groupSockAddr = new InetSocketAddress(groupAddress, multicastPort);

            MulticastSocket rs = new MulticastSocket(null);
            rs.setReuseAddress(true);
            rs.bind(new InetSocketAddress(multicastPort));
            rs.setSoTimeout(1000);

            List<NetworkInterface> joined = joinAllMulticastInterfaces(rs, groupSockAddr);
            if (joined.isEmpty()) {
                rs.close();
                throw new IOException("No multicast-capable network interface available");
            }

            MulticastSocket ss = new MulticastSocket();
            ss.setTimeToLive(1);

            this.recvSocket = rs;
            this.sendSocket = ss;
            this.joinedInterfaces = List.copyOf(joined);
            this.multicastActive = true;

            recvThread = new Thread(this::receiveLoop, "e2ee-lan-discovery-rx");
            recvThread.setDaemon(true);
            recvThread.start();

            announcer = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "e2ee-lan-discovery-tx");
                t.setDaemon(true);
                return t;
            });
            announcer.scheduleAtFixedRate(
                    this::broadcastAndPruneSafe,
                    0L,
                    ANNOUNCE_INTERVAL_MS,
                    TimeUnit.MILLISECONDS);
            notifyStatus(
                    "LAN multicast discovery active on " + multicastGroup + ":" + multicastPort,
                    true);
        } catch (IOException ex) {
            multicastActive = false;
            closeSockets();
            notifyStatus(
                    "Multicast unavailable (" + ex.getMessage() + "). Use manual Connect to IP below.",
                    false);
        }
    }

    public void announceNow() {
        if (!running || !multicastActive) {
            return;
        }
        broadcastAndPruneSafe();
    }

    @Override
    public synchronized void close() {
        running = false;
        multicastActive = false;
        if (announcer != null) {
            announcer.shutdownNow();
            announcer = null;
        }
        closeSockets();
        if (recvThread != null) {
            recvThread.interrupt();
            recvThread = null;
        }
        peers.clear();
    }

    /**
     * Builds and ECDSA-signs a binary LAN discovery announcement packet.
     */
    public static byte[] encodeSignedAnnouncement(
            String userId,
            String displayName,
            int tcpPort,
            PublicKey rsaPublicKey,
            PublicKey ecdsaPublicKey,
            PrivateKey signingPrivateKey,
            long ts) throws GeneralSecurityException {
        if (!Envelope.isValidIdentifier(userId)) {
            throw new IllegalArgumentException("Invalid userId");
        }
        String effectiveName = (displayName == null || displayName.isBlank())
                ? userId.trim()
                : displayName.trim();
        if (!Envelope.isValidIdentifier(effectiveName)) {
            throw new IllegalArgumentException("Invalid displayName");
        }
        if (tcpPort <= 0 || tcpPort > 65535) {
            throw new IllegalArgumentException("Invalid tcpPort: " + tcpPort);
        }
        if (rsaPublicKey == null || ecdsaPublicKey == null || signingPrivateKey == null) {
            throw new IllegalArgumentException("Keys must not be null");
        }

        byte[] rsaSpki = Rsa.encodePublicKey(rsaPublicKey);
        byte[] ecdsaSpki = Signing.encodePublicKey(ecdsaPublicKey);
        try {
            ByteArrayOutputStream signedOut = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(signedOut);
            dos.write(MAGIC);
            dos.writeUTF(userId.trim());
            dos.writeUTF(effectiveName);
            dos.writeInt(tcpPort);
            dos.writeLong(ts);
            dos.writeInt(rsaSpki.length);
            dos.write(rsaSpki);
            dos.writeInt(ecdsaSpki.length);
            dos.write(ecdsaSpki);
            dos.flush();

            byte[] signedBytes = signedOut.toByteArray();
            byte[] sig = Signing.sign(signedBytes, signingPrivateKey);

            ByteArrayOutputStream full = new ByteArrayOutputStream(signedBytes.length + 4 + sig.length);
            DataOutputStream out = new DataOutputStream(full);
            out.write(signedBytes);
            out.writeInt(sig.length);
            out.write(sig);
            out.flush();
            byte[] packet = full.toByteArray();
            if (packet.length > MAX_PACKET_BYTES) {
                throw new IllegalArgumentException("Announcement exceeds max UDP packet size");
            }
            return packet;
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream failure", e);
        }
    }

    /**
     * Parses and verifies a signed LAN discovery announcement packet.
     * Verifies the ECDSA signature before trusting or decoding the RSA key.
     */
    public static Announcement parseAndVerifyAnnouncement(byte[] packet, int length) {
        if (packet == null || length <= MAGIC.length || length > packet.length || length > MAX_PACKET_BYTES) {
            return null;
        }
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(packet, 0, length));
            byte[] magic = in.readNBytes(MAGIC.length);
            if (!Arrays.equals(magic, MAGIC)) {
                return null;
            }
            String userId = in.readUTF();
            String displayName = in.readUTF();
            if (!Envelope.isValidIdentifier(userId) || !Envelope.isValidIdentifier(displayName)) {
                return null;
            }
            int tcpPort = in.readInt();
            if (tcpPort <= 0 || tcpPort > 65535) {
                return null;
            }
            long ts = in.readLong();

            int rsaLen = in.readInt();
            if (rsaLen <= 0 || rsaLen > Rsa.MAX_SPKI_BYTES || rsaLen > in.available()) {
                return null;
            }
            byte[] rsaSpki = in.readNBytes(rsaLen);

            int ecdsaLen = in.readInt();
            if (ecdsaLen <= 0 || ecdsaLen > Signing.MAX_SPKI_BYTES || ecdsaLen > in.available()) {
                return null;
            }
            byte[] ecdsaSpki = in.readNBytes(ecdsaLen);

            int signedEnd = length - in.available();
            int sigLen = in.readInt();
            if (sigLen <= 0 || sigLen > Signing.MAX_SIG_BYTES || sigLen > in.available()) {
                return null;
            }
            byte[] sig = in.readNBytes(sigLen);
            if (in.available() != 0) {
                return null;
            }

            byte[] signedBytes = Arrays.copyOf(packet, signedEnd);
            PublicKey ecdsaPublicKey = Signing.decodePublicKey(ecdsaSpki);
            // Verify signature FIRST before decoding or trusting the announced RSA key.
            if (!Signing.verify(signedBytes, sig, ecdsaPublicKey)) {
                return null;
            }
            PublicKey rsaPublicKey = Rsa.decodePublicKey(rsaSpki);
            return new Announcement(
                    userId,
                    displayName,
                    tcpPort,
                    ts,
                    rsaPublicKey,
                    ecdsaPublicKey,
                    rsaSpki,
                    ecdsaSpki,
                    sig);
        } catch (IOException | GeneralSecurityException e) {
            return null;
        }
    }

    /**
     * Parses, verifies signature, and enforces bounded clock skew around {@code nowMs}.
     */
    public static Announcement parseAndVerifyAnnouncement(
            byte[] packet, int length, long nowMs, long maxSkewMs) {
        Announcement ann = parseAndVerifyAnnouncement(packet, length);
        if (ann == null) {
            return null;
        }
        if (maxSkewMs >= 0L && Math.abs(nowMs - ann.ts()) > maxSkewMs) {
            return null;
        }
        return ann;
    }

    /**
     * Returns candidate local IPv4 addresses (non-loopback LAN addresses first, then 127.0.0.1)
     * so users can easily share their address for manual Connect-to-IP fallback.
     */
    public static List<String> getLocalLanAddresses() {
        List<String> lan = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            while (ifs != null && ifs.hasMoreElements()) {
                NetworkInterface nif = ifs.nextElement();
                if (!nif.isUp() || nif.isLoopback()) {
                    continue;
                }
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                        String host = addr.getHostAddress();
                        if (!lan.contains(host)) {
                            lan.add(host);
                        }
                    }
                }
            }
        } catch (IOException ignored) {
            // Fall back to loopback below.
        }
        if (!lan.contains("127.0.0.1")) {
            lan.add("127.0.0.1");
        }
        return List.copyOf(lan);
    }

    private void broadcastAndPruneSafe() {
        if (!running || !multicastActive) {
            return;
        }
        long now = clock.getAsLong();
        pruneStalePeers(now);
        try {
            byte[] payload = encodeSignedAnnouncement(
                    selfUserId,
                    selfDisplayName,
                    tcpListenPort,
                    rsaPublicKey,
                    ecdsaPublicKey,
                    signingPrivateKey,
                    now);
            synchronized (sendLock) {
                MulticastSocket ss = sendSocket;
                if (ss == null || ss.isClosed()) {
                    return;
                }
                for (NetworkInterface nif : joinedInterfaces) {
                    try {
                        ss.setNetworkInterface(nif);
                        DatagramPacket pkt = new DatagramPacket(
                                payload, payload.length, groupAddress, multicastPort);
                        ss.send(pkt);
                    } catch (IOException ignored) {
                        // Continue broadcasting on remaining interfaces.
                    }
                }
            }
        } catch (GeneralSecurityException ex) {
            notifyStatus("Announcement signing error: " + ex.getMessage(), false);
        }
    }

    private void receiveLoop() {
        byte[] buf = new byte[MAX_PACKET_BYTES];
        while (running) {
            MulticastSocket rs = recvSocket;
            if (rs == null || rs.isClosed()) {
                break;
            }
            DatagramPacket packet = new DatagramPacket(buf, buf.length);
            try {
                rs.receive(packet);
                long now = clock.getAsLong();
                String host = stripScope(packet.getAddress().getHostAddress());
                processIncomingPacket(packet.getData(), packet.getLength(), host, now);
            } catch (SocketTimeoutException timeout) {
                pruneStalePeers(clock.getAsLong());
            } catch (IOException ex) {
                if (running) {
                    notifyStatus("Multicast receive stopped: " + ex.getMessage(), false);
                }
                break;
            }
        }
    }

    /**
     * Verifies and ingests a raw discovery packet into the peer table. Exposed package/publicly so
     * tests can exercise peer tracking, self-filtering, and TTL pruning without OS multicast.
     */
    public boolean processIncomingPacket(byte[] data, int length, String sourceHost, long nowMs) {
        Announcement ann = parseAndVerifyAnnouncement(data, length, nowMs, MAX_CLOCK_SKEW_MS);
        if (ann == null) {
            return false;
        }
        if (ann.userId().equals(selfUserId) || Arrays.equals(ann.ecdsaSpki(), selfEcdsaSpki)) {
            return false;
        }
        String cleanHost = sourceHost == null ? "" : stripScope(sourceHost.trim());
        if (cleanHost.isEmpty()) {
            return false;
        }
        DiscoveredPeer peer = new DiscoveredPeer(
                ann.userId(),
                ann.displayName(),
                cleanHost,
                ann.tcpPort(),
                ann.rsaPublicKey(),
                ann.ecdsaPublicKey(),
                ann.rsaSpki(),
                ann.ecdsaSpki(),
                nowMs);
        DiscoveredPeer prev = peers.put(peer.key(), peer);
        if (prev == null || !prev.displayName().equals(peer.displayName())
                || !Arrays.equals(prev.ecdsaSpki(), peer.ecdsaSpki())) {
            notifyPeersUpdated();
        }
        return true;
    }

    public boolean pruneStalePeers(long nowMs) {
        boolean removed = peers.entrySet().removeIf(entry ->
                nowMs - entry.getValue().lastSeenMs() > PEER_TTL_MS);
        if (removed) {
            notifyPeersUpdated();
        }
        return removed;
    }

    private void notifyPeersUpdated() {
        List<DiscoveredPeer> snapshot = getDiscoveredPeers();
        for (Listener listener : listeners) {
            listener.onPeersUpdated(snapshot);
        }
    }

    private void notifyStatus(String message, boolean active) {
        for (Listener listener : listeners) {
            listener.onDiscoveryStatus(message, active);
        }
    }

    private void closeSockets() {
        MulticastSocket rs = recvSocket;
        recvSocket = null;
        if (rs != null) {
            if (groupSockAddr != null) {
                for (NetworkInterface nif : joinedInterfaces) {
                    try {
                        rs.leaveGroup(groupSockAddr, nif);
                    } catch (IOException ignored) {
                        // Best-effort leave.
                    }
                }
            }
            rs.close();
        }
        synchronized (sendLock) {
            MulticastSocket ss = sendSocket;
            sendSocket = null;
            if (ss != null) {
                ss.close();
            }
        }
        joinedInterfaces = List.of();
    }

    private static List<NetworkInterface> joinAllMulticastInterfaces(
            MulticastSocket sock, SocketAddress groupSockAddr) throws IOException {
        List<NetworkInterface> joined = new ArrayList<>();
        Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
        while (ifs != null && ifs.hasMoreElements()) {
            NetworkInterface nif = ifs.nextElement();
            try {
                if (nif.isUp() && nif.supportsMulticast() && hasIpv4Address(nif)) {
                    sock.joinGroup(groupSockAddr, nif);
                    joined.add(nif);
                }
            } catch (IOException ignored) {
                // Skip virtual/VPN adapters that fail multicast join.
            }
        }
        if (joined.isEmpty()) {
            NetworkInterface lo = NetworkInterface.getByInetAddress(InetAddress.getLoopbackAddress());
            if (lo != null && lo.isUp()) {
                sock.joinGroup(groupSockAddr, lo);
                joined.add(lo);
            }
        }
        return joined;
    }

    private static boolean hasIpv4Address(NetworkInterface nif) {
        Enumeration<InetAddress> addrs = nif.getInetAddresses();
        while (addrs.hasMoreElements()) {
            if (addrs.nextElement() instanceof Inet4Address) {
                return true;
            }
        }
        return false;
    }

    private static String stripScope(String host) {
        int pct = host.indexOf('%');
        return pct >= 0 ? host.substring(0, pct) : host;
    }
}
