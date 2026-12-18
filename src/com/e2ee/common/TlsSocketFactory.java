package com.e2ee.common;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Optional TLS transport helper using standard JSSE ({@link SSLServerSocket} / {@link SSLSocket})
 * and JDK {@code keytool} keystores.
 *
 * <p>Disabled by default so plain localhost TCP continues to work with zero certificate setup.
 * Note: inner E2EE (RSA-OAEP + AES-256-GCM + ECDSA P-256 + peer key pinning) remains active
 * regardless of whether TLS is enabled on the socket.
 */
public final class TlsSocketFactory {

    public static final String PROP_TLS_ENABLED = "e2ee.tls.enabled";
    public static final String PROP_KEYSTORE = "e2ee.tls.keystore";
    public static final String PROP_KEYSTORE_PASS = "e2ee.tls.keystorePass";
    public static final String PROP_KEY_PASS = "e2ee.tls.keyPass";
    public static final String PROP_TRUSTSTORE = "e2ee.tls.truststore";
    public static final String PROP_TRUSTSTORE_PASS = "e2ee.tls.truststorePass";
    public static final String PROP_TRUST_ALL = "e2ee.tls.trustAll";

    private static final String[] PREFERRED_PROTOCOLS = { "TLSv1.3", "TLSv1.2" };

    /**
     * Server-side TLS configuration backed by a {@code keytool} PKCS12/JKS keystore.
     */
    public static final class ServerTlsConfig {

        private final boolean enabled;
        private final Path keystorePath;
        private final char[] keystorePassword;
        private final char[] keyPassword;

        private ServerTlsConfig(
                boolean enabled,
                Path keystorePath,
                char[] keystorePassword,
                char[] keyPassword) {
            this.enabled = enabled;
            this.keystorePath = keystorePath;
            this.keystorePassword = keystorePassword == null ? null : keystorePassword.clone();
            this.keyPassword = keyPassword == null ? null : keyPassword.clone();
        }

        public static ServerTlsConfig disabled() {
            return new ServerTlsConfig(false, null, null, null);
        }

        public static ServerTlsConfig fromKeystore(
                Path keystorePath, char[] keystorePassword, char[] keyPassword) {
            if (keystorePath == null) {
                throw new IllegalArgumentException("Keystore path must not be null");
            }
            char[] ksPass = keystorePassword == null ? new char[0] : keystorePassword;
            char[] kPass = keyPassword == null ? ksPass : keyPassword;
            return new ServerTlsConfig(true, keystorePath, ksPass, kPass);
        }

        public static ServerTlsConfig fromProperties() {
            String ksProp = trimToNull(System.getProperty(PROP_KEYSTORE));
            boolean enabled = Boolean.getBoolean(PROP_TLS_ENABLED) || ksProp != null;
            if (!enabled) {
                return disabled();
            }
            if (ksProp == null) {
                throw new IllegalStateException(
                        "TLS enabled on server, but no keystore configured (-D" + PROP_KEYSTORE + "=...)");
            }
            String ksPassProp = System.getProperty(PROP_KEYSTORE_PASS, "");
            String keyPassProp = System.getProperty(PROP_KEY_PASS, ksPassProp);
            return fromKeystore(
                    Path.of(ksProp),
                    ksPassProp.toCharArray(),
                    keyPassProp.toCharArray());
        }

        public boolean enabled() {
            return enabled;
        }

        public Path keystorePath() {
            return keystorePath;
        }

        char[] keystorePasswordCopy() {
            return keystorePassword == null ? new char[0] : keystorePassword.clone();
        }

        char[] keyPasswordCopy() {
            return keyPassword == null ? new char[0] : keyPassword.clone();
        }
    }

    /**
     * Client-side TLS configuration supporting either an explicit truststore or explicit
     * self-signed acceptance for local development.
     */
    public static final class ClientTlsConfig {

        private final boolean enabled;
        private final Path truststorePath;
        private final char[] truststorePassword;
        private final boolean trustSelfSigned;

        private ClientTlsConfig(
                boolean enabled,
                Path truststorePath,
                char[] truststorePassword,
                boolean trustSelfSigned) {
            this.enabled = enabled;
            this.truststorePath = truststorePath;
            this.truststorePassword = truststorePassword == null ? null : truststorePassword.clone();
            this.trustSelfSigned = trustSelfSigned;
        }

        public static ClientTlsConfig disabled() {
            return new ClientTlsConfig(false, null, null, false);
        }

        public static ClientTlsConfig withTruststore(Path truststorePath, char[] truststorePassword) {
            if (truststorePath == null) {
                throw new IllegalArgumentException("Truststore path must not be null");
            }
            return new ClientTlsConfig(
                    true,
                    truststorePath,
                    truststorePassword == null ? new char[0] : truststorePassword,
                    false);
        }

        public static ClientTlsConfig trustingSelfSigned() {
            return new ClientTlsConfig(true, null, null, true);
        }

        public static ClientTlsConfig fromProperties() {
            String tsProp = trimToNull(System.getProperty(PROP_TRUSTSTORE));
            boolean enabled = Boolean.getBoolean(PROP_TLS_ENABLED) || tsProp != null;
            if (!enabled) {
                return disabled();
            }
            if (tsProp != null) {
                String tsPass = System.getProperty(PROP_TRUSTSTORE_PASS, "");
                return withTruststore(Path.of(tsProp), tsPass.toCharArray());
            }
            if (Boolean.getBoolean(PROP_TRUST_ALL)) {
                return trustingSelfSigned();
            }
            return new ClientTlsConfig(true, null, null, false);
        }

        public boolean enabled() {
            return enabled;
        }

        public Path truststorePath() {
            return truststorePath;
        }

        public boolean trustSelfSigned() {
            return trustSelfSigned;
        }

        char[] truststorePasswordCopy() {
            return truststorePassword == null ? new char[0] : truststorePassword.clone();
        }
    }

    private TlsSocketFactory() {
    }

    public static SSLContext createServerSslContext(ServerTlsConfig config)
            throws IOException, GeneralSecurityException {
        if (config == null || !config.enabled() || config.keystorePath() == null) {
            throw new IllegalArgumentException("Server TLS configuration is incomplete");
        }
        char[] ksPass = config.keystorePasswordCopy();
        char[] keyPass = config.keyPasswordCopy();
        try {
            KeyStore ks = KeyStore.getInstance(config.keystorePath().toFile(), ksPass);
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(
                    KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, keyPass);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf.getKeyManagers(), null, new SecureRandom());
            return ctx;
        } finally {
            Arrays.fill(ksPass, '\0');
            Arrays.fill(keyPass, '\0');
        }
    }

    public static ServerSocket createServerSocket(int port, ServerTlsConfig config) throws IOException {
        if (config == null || !config.enabled()) {
            return new ServerSocket(port);
        }
        try {
            SSLContext ctx = createServerSslContext(config);
            SSLServerSocketFactory factory = ctx.getServerSocketFactory();
            SSLServerSocket sslServer = (SSLServerSocket) factory.createServerSocket(port);
            String[] protocols = filterSupportedProtocols(sslServer.getSupportedProtocols());
            if (protocols.length > 0) {
                sslServer.setEnabledProtocols(protocols);
            }
            return sslServer;
        } catch (GeneralSecurityException e) {
            throw new IOException("Failed to initialize TLS server socket: " + e.getMessage(), e);
        }
    }

    public static SSLContext createClientSslContext(ClientTlsConfig config)
            throws IOException, GeneralSecurityException {
        if (config == null || !config.enabled()) {
            return SSLContext.getDefault();
        }
        if (config.truststorePath() != null) {
            char[] tsPass = config.truststorePasswordCopy();
            try {
                KeyStore ts = KeyStore.getInstance(config.truststorePath().toFile(), tsPass);
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(
                        TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ts);
                SSLContext ctx = SSLContext.getInstance("TLS");
                ctx.init(null, tmf.getTrustManagers(), new SecureRandom());
                return ctx;
            } finally {
                Arrays.fill(tsPass, '\0');
            }
        }
        if (config.trustSelfSigned()) {
            // Explicit opt-in for local keytool self-signed certs; inner E2EE still pins peer keys.
            TrustManager[] trustAll = {
                new X509TrustManager() {
                    @Override
                    public void checkClientTrusted(X509Certificate[] chain, String authType) {
                    }

                    @Override
                    public void checkServerTrusted(X509Certificate[] chain, String authType) {
                    }

                    @Override
                    public X509Certificate[] getAcceptedIssuers() {
                        return new X509Certificate[0];
                    }
                }
            };
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, trustAll, new SecureRandom());
            return ctx;
        }
        return SSLContext.getDefault();
    }

    public static Socket createClientSocket(
            String host, int port, int connectTimeoutMs, ClientTlsConfig config) throws IOException {
        Socket plain = new Socket();
        try {
            plain.connect(new InetSocketAddress(host, port), connectTimeoutMs);
            plain.setTcpNoDelay(true);
            if (config == null || !config.enabled()) {
                return plain;
            }
            SSLContext ctx = createClientSslContext(config);
            SSLSocket ssl = (SSLSocket) ctx.getSocketFactory().createSocket(plain, host, port, true);
            String[] protocols = filterSupportedProtocols(ssl.getSupportedProtocols());
            if (protocols.length > 0) {
                ssl.setEnabledProtocols(protocols);
            }
            ssl.setSoTimeout(connectTimeoutMs);
            ssl.startHandshake();
            ssl.setSoTimeout(0);
            return ssl;
        } catch (GeneralSecurityException e) {
            closeQuietly(plain);
            throw new IOException("Failed to initialize TLS client socket: " + e.getMessage(), e);
        } catch (IOException e) {
            closeQuietly(plain);
            throw e;
        }
    }

    private static String[] filterSupportedProtocols(String[] supported) {
        if (supported == null || supported.length == 0) {
            return new String[0];
        }
        List<String> chosen = new ArrayList<>();
        for (String preferred : PREFERRED_PROTOCOLS) {
            for (String candidate : supported) {
                if (preferred.equals(candidate)) {
                    chosen.add(preferred);
                    break;
                }
            }
        }
        return chosen.toArray(new String[0]);
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Best-effort cleanup on handshake failure.
            }
        }
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
