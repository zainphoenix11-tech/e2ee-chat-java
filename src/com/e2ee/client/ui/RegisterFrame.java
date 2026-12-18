package com.e2ee.client.ui;

import com.e2ee.client.AuthClient;
import com.e2ee.client.ChatClient;
import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.AuthCrypto;
import com.e2ee.common.Envelope;
import com.e2ee.common.TlsSocketFactory;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;
import com.e2ee.server.AccountStore;
import com.e2ee.server.ChatServer;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;

/**
 * Account registration screen (Phase J4).
 * Derives a blind {@code loginSecret} (310,000 PBKDF2 iterations; password never leaves client),
 * registers keys with the server, initializes the encrypted local vault, and opens {@link ChatFrame}.
 */
public final class RegisterFrame extends JFrame {

    private static final long serialVersionUID = 1L;

    private final JTextField hostField;
    private final JTextField portField;
    private final JTextField usernameField = new JTextField(20);
    private final JPasswordField passwordField = new JPasswordField(20);
    private final JPasswordField confirmField = new JPasswordField(20);
    private final JTextField roomField;
    private final JCheckBox tlsCheckBox = new JCheckBox("Use TLS (SSL) for server connection");
    private final JButton registerButton = new JButton("Create Account");
    private final JButton backButton = new JButton("Back to Login");
    private final JLabel statusLabel = new JLabel(" ");

    public RegisterFrame(String host, String port, String room) {
        this(host, port, room, TlsSocketFactory.ClientTlsConfig.fromProperties().enabled());
    }

    public RegisterFrame(String host, String port, String room, boolean tlsEnabled) {
        super("E2EE Chat - Register");
        this.hostField = new JTextField(host == null || host.isBlank() ? "127.0.0.1" : host, 20);
        this.portField = new JTextField(
                port == null || port.isBlank() ? String.valueOf(ChatServer.DEFAULT_PORT) : port, 20);
        this.roomField = new JTextField(room == null || room.isBlank() ? "general" : room, 20);
        this.tlsCheckBox.setSelected(tlsEnabled);

        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setResizable(false);
        buildUi();
        pack();
        setLocationRelativeTo(null);
    }

    private void buildUi() {
        JPanel root = new JPanel(new BorderLayout(12, 12));
        root.setBackground(DarkTheme.BG_PANEL);
        root.setBorder(BorderFactory.createEmptyBorder(16, 18, 16, 18));

        JLabel banner = new JLabel("Create E2EE Account (Zero-Knowledge Auth + Encrypted Local Vault)");
        banner.setOpaque(true);
        banner.setBackground(DarkTheme.BG_SURFACE);
        banner.setForeground(DarkTheme.ACCENT);
        banner.setFont(DarkTheme.UI_FONT_BOLD);
        banner.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        root.add(banner, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBackground(DarkTheme.BG_PANEL);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 6, 5, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        addRow(form, gbc, 0, "Server Host:", hostField);
        addRow(form, gbc, 1, "Server Port:", portField);
        addRow(form, gbc, 2, "Username (3-32 chars):", usernameField);
        addRow(form, gbc, 3, "Password:", passwordField);
        addRow(form, gbc, 4, "Confirm Password:", confirmField);
        addRow(form, gbc, 5, "Initial Room:", roomField);

        DarkTheme.styleCheckBox(tlsCheckBox, DarkTheme.BG_PANEL);
        tlsCheckBox.setToolTipText(
                "Optional SSLSocket TLS (uses -De2ee.tls.truststore if set, otherwise accepts self-signed dev cert)");
        gbc.gridx = 1;
        gbc.gridy = 6;
        gbc.weightx = 1.0;
        form.add(tlsCheckBox, gbc);
        root.add(form, BorderLayout.CENTER);

        statusLabel.setForeground(DarkTheme.TEXT_MUTED);
        DarkTheme.styleButton(registerButton, DarkTheme.ButtonStyle.PRIMARY);
        registerButton.addActionListener(e -> onRegister());
        getRootPane().setDefaultButton(registerButton);

        DarkTheme.styleButton(backButton, DarkTheme.ButtonStyle.SECONDARY);
        backButton.addActionListener(e -> {
            new LoginFrame(
                    hostField.getText().trim(),
                    portField.getText().trim(),
                    roomField.getText().trim(),
                    tlsCheckBox.isSelected())
                    .setVisible(true);
            dispose();
        });

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.setBackground(DarkTheme.BG_PANEL);
        buttons.add(backButton);
        buttons.add(registerButton);

        JPanel footer = new JPanel(new BorderLayout(8, 0));
        footer.setBackground(DarkTheme.BG_PANEL);
        footer.add(statusLabel, BorderLayout.WEST);
        footer.add(buttons, BorderLayout.EAST);
        root.add(footer, BorderLayout.SOUTH);

        setContentPane(root);
    }

    private static void addRow(JPanel panel, GridBagConstraints gbc, int row, String label, JTextField field) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.weightx = 0;
        JLabel lbl = new JLabel(label);
        lbl.setForeground(DarkTheme.TEXT_PRIMARY);
        panel.add(lbl, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(5, 8, 5, 8)));
        panel.add(field, gbc);
    }

    private void onRegister() {
        String host = hostField.getText().trim();
        String portText = portField.getText().trim();
        String username = usernameField.getText().trim();
        String room = roomField.getText().trim();
        char[] password = passwordField.getPassword();
        char[] confirm = confirmField.getPassword();

        if (host.isEmpty()) {
            zero(password, confirm);
            showError("Host must not be empty.");
            return;
        }
        int port;
        try {
            port = Integer.parseInt(portText);
        } catch (NumberFormatException ex) {
            zero(password, confirm);
            showError("Port must be a valid integer between 1 and 65535.");
            return;
        }
        if (port <= 0 || port > 65535) {
            zero(password, confirm);
            showError("Port must be between 1 and 65535.");
            return;
        }
        if (!AccountStore.isValidUsername(username)) {
            zero(password, confirm);
            showError("Username must be 3-32 characters using letters, numbers, or underscores.");
            return;
        }
        if (password.length == 0) {
            zero(password, confirm);
            showError("Password must not be empty.");
            return;
        }
        if (!Arrays.equals(password, confirm)) {
            zero(password, confirm);
            showError("Passwords do not match.");
            return;
        }
        zero(confirm);
        if (!Envelope.isValidRoomId(room)) {
            zero(password);
            showError("Invalid room ID.");
            return;
        }

        String canonical = username.toLowerCase(Locale.ROOT);
        TlsSocketFactory.ClientTlsConfig tlsConfig = resolveTlsConfig();
        setBusy(true, "Generating keys & registering...");

        SwingWorker<Void, Void> worker = new SwingWorker<>() {
            private AuthClient.RegisterResult regResult;
            private AccountStorage storage;
            private AccountStorage.UnlockedAccount unlocked;
            private Exception failure;

            @Override
            protected Void doInBackground() {
                try {
                    KeyPair rsa = Rsa.generateKeyPair();
                    KeyPair ecdsa = Signing.generateKeyPair();
                    String rsaB64 = Base64.getEncoder().encodeToString(Rsa.encodePublicKey(rsa.getPublic()));
                    String ecdsaB64 = Base64.getEncoder().encodeToString(Signing.encodePublicKey(ecdsa.getPublic()));
                    String loginSecret = AuthCrypto.deriveLoginSecret(password, canonical);

                    regResult = AuthClient.register(
                            host, port, canonical, loginSecret, rsaB64, ecdsaB64, tlsConfig);
                    storage = new AccountStorage(canonical);
                    unlocked = storage.initializeNew(password, rsa, ecdsa);
                } catch (Exception ex) {
                    failure = ex;
                } finally {
                    zero(password);
                }
                return null;
            }

            @Override
            protected void done() {
                setBusy(false, " ");
                if (failure != null) {
                    showError(failure.getMessage());
                    return;
                }
                ChatClient client = new ChatClient(host, port, canonical, regResult.token(), tlsConfig);
                ChatFrame chatFrame = new ChatFrame(client, room, storage, unlocked);
                chatFrame.setVisible(true);
                dispose();
            }
        };
        worker.execute();
    }

    private TlsSocketFactory.ClientTlsConfig resolveTlsConfig() {
        if (!tlsCheckBox.isSelected()) {
            return TlsSocketFactory.ClientTlsConfig.disabled();
        }
        TlsSocketFactory.ClientTlsConfig propConfig = TlsSocketFactory.ClientTlsConfig.fromProperties();
        if (propConfig.enabled() && (propConfig.truststorePath() != null || propConfig.trustSelfSigned())) {
            return propConfig;
        }
        return TlsSocketFactory.ClientTlsConfig.trustingSelfSigned();
    }

    private void setBusy(boolean busy, String status) {
        registerButton.setEnabled(!busy);
        backButton.setEnabled(!busy);
        statusLabel.setText(status);
    }

    private void showError(String message) {
        JOptionPane.showMessageDialog(this, message, "Registration Error", JOptionPane.ERROR_MESSAGE);
    }

    private static void zero(char[]... arrays) {
        for (char[] arr : arrays) {
            if (arr != null) {
                Arrays.fill(arr, '\0');
            }
        }
    }
}
