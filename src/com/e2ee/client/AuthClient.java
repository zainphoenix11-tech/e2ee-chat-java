package com.e2ee.client;

import com.e2ee.common.Control;
import com.e2ee.common.FrameIO;
import com.e2ee.common.TlsSocketFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.util.UUID;

/**
 * Synchronous TCP helper for pre-chat account operations ({@code REGISTER}, {@code LOGIN},
 * {@code LOGOUT}, and pre-session {@code REPLACE_KEYS}) over binary {@link Control} frames.
 */
public final class AuthClient {

    private static final int TIMEOUT_MS = 10_000;

    public record RegisterResult(String username, String token, long expiresAtMs) {
    }

    public record LoginResult(
            String username,
            String token,
            long expiresAtMs,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64) {
    }

    public record DirectoryKeys(String username, String rsaPublicKeyB64, String ecdsaPublicKeyB64) {
    }

    public static final class AuthException extends IOException {
        private static final long serialVersionUID = 1L;
        private final String reason;

        public AuthException(String reason, String message) {
            super(message != null && !message.isBlank() ? message : reason);
            this.reason = reason;
        }

        public String getReason() {
            return reason;
        }
    }

    private AuthClient() {
    }

    public static RegisterResult register(
            String host,
            int port,
            String username,
            String loginSecretB64,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64) throws IOException {
        return register(
                host,
                port,
                username,
                loginSecretB64,
                rsaPublicKeyB64,
                ecdsaPublicKeyB64,
                TlsSocketFactory.ClientTlsConfig.disabled());
    }

    public static RegisterResult register(
            String host,
            int port,
            String username,
            String loginSecretB64,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64,
            TlsSocketFactory.ClientTlsConfig tlsConfig) throws IOException {
        String reqId = UUID.randomUUID().toString();
        Control resp = sendSingleRequest(
                host,
                port,
                Control.register(reqId, username, loginSecretB64, rsaPublicKeyB64, ecdsaPublicKeyB64),
                Control.OP_REGISTER_OK,
                tlsConfig);
        return new RegisterResult(
                resp.get("username"),
                resp.get("token"),
                parseLongOrZero(resp.get("expiresAt")));
    }

    public static LoginResult login(
            String host, int port, String username, String loginSecretB64) throws IOException {
        return login(host, port, username, loginSecretB64, TlsSocketFactory.ClientTlsConfig.disabled());
    }

    public static LoginResult login(
            String host,
            int port,
            String username,
            String loginSecretB64,
            TlsSocketFactory.ClientTlsConfig tlsConfig) throws IOException {
        String reqId = UUID.randomUUID().toString();
        Control resp = sendSingleRequest(
                host,
                port,
                Control.login(reqId, username, loginSecretB64),
                Control.OP_LOGIN_OK,
                tlsConfig);
        return new LoginResult(
                resp.get("username"),
                resp.get("token"),
                parseLongOrZero(resp.get("expiresAt")),
                resp.get("rsaPublicKey"),
                resp.get("ecdsaPublicKey"));
    }

    public static void logout(String host, int port, String token) {
        logout(host, port, token, TlsSocketFactory.ClientTlsConfig.disabled());
    }

    public static void logout(
            String host, int port, String token, TlsSocketFactory.ClientTlsConfig tlsConfig) {
        if (token == null || token.isBlank()) {
            return;
        }
        try {
            sendSingleRequest(
                    host,
                    port,
                    Control.logout(UUID.randomUUID().toString(), token),
                    Control.OP_LOGOUT_OK,
                    tlsConfig);
        } catch (IOException ignored) {
            // Best-effort logout.
        }
    }

    public static void replaceKeys(
            String host,
            int port,
            String token,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64) throws IOException {
        replaceKeys(
                host,
                port,
                token,
                rsaPublicKeyB64,
                ecdsaPublicKeyB64,
                TlsSocketFactory.ClientTlsConfig.disabled());
    }

    public static void replaceKeys(
            String host,
            int port,
            String token,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64,
            TlsSocketFactory.ClientTlsConfig tlsConfig) throws IOException {
        try (Socket socket = connectSocket(host, port, tlsConfig)) {
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();

            FrameIO.writeFrame(out, Control.auth(UUID.randomUUID().toString(), token).toPayload());
            Control authResp = readControlExpected(in, Control.OP_AUTH_OK);
            if (!Control.OP_AUTH_OK.equals(authResp.getOp())) {
                throw new AuthException("auth-failed", "Authentication failed");
            }

            FrameIO.writeFrame(out, Control.replaceKeys(
                    UUID.randomUUID().toString(), rsaPublicKeyB64, ecdsaPublicKeyB64).toPayload());
            readControlExpected(in, Control.OP_REPLACE_KEYS_OK);
        }
    }

    public static DirectoryKeys lookupKeys(
            String host, int port, String token, String targetUsername) throws IOException {
        return lookupKeys(
                host, port, token, targetUsername, TlsSocketFactory.ClientTlsConfig.disabled());
    }

    public static DirectoryKeys lookupKeys(
            String host,
            int port,
            String token,
            String targetUsername,
            TlsSocketFactory.ClientTlsConfig tlsConfig) throws IOException {
        try (Socket socket = connectSocket(host, port, tlsConfig)) {
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();

            FrameIO.writeFrame(out, Control.auth(UUID.randomUUID().toString(), token).toPayload());
            readControlExpected(in, Control.OP_AUTH_OK);

            FrameIO.writeFrame(out, Control.lookupKeys(
                    UUID.randomUUID().toString(), targetUsername).toPayload());
            Control resp = readControlExpected(in, Control.OP_LOOKUP_KEYS_OK);
            return new DirectoryKeys(
                    resp.get("username"),
                    resp.get("rsaPublicKey"),
                    resp.get("ecdsaPublicKey"));
        }
    }

    private static Control sendSingleRequest(
            String host,
            int port,
            Control request,
            String expectedOp,
            TlsSocketFactory.ClientTlsConfig tlsConfig) throws IOException {
        try (Socket socket = connectSocket(host, port, tlsConfig)) {
            FrameIO.writeFrame(socket.getOutputStream(), request.toPayload());
            return readControlExpected(socket.getInputStream(), expectedOp);
        }
    }

    private static Socket connectSocket(
            String host, int port, TlsSocketFactory.ClientTlsConfig tlsConfig) throws IOException {
        Socket socket = TlsSocketFactory.createClientSocket(host, port, TIMEOUT_MS, tlsConfig);
        socket.setSoTimeout(TIMEOUT_MS);
        return socket;
    }

    private static Control readControlExpected(InputStream in, String expectedOp) throws IOException {
        byte[] payload = FrameIO.readFrame(in);
        if (payload == null) {
            throw new IOException("Server closed connection");
        }
        Control control = Control.fromPayload(payload);
        String op = control.getOp();
        if (expectedOp.equals(op)) {
            return control;
        }
        if (Control.OP_AUTH_ERR.equals(op)) {
            throw new AuthException(control.get("reason"), control.get("message"));
        }
        if (Control.OP_ERROR.equals(op)) {
            throw new AuthException(control.get("reason"), control.get("reason"));
        }
        throw new IOException("Unexpected server response: " + op);
    }

    private static long parseLongOrZero(String raw) {
        if (raw == null || raw.isBlank()) {
            return 0L;
        }
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            return 0L;
        }
    }
}
