package com.e2ee.client.ui;

import com.e2ee.client.AuthClient;
import com.e2ee.client.ChatClient;
import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.AuthCrypto;
import com.e2ee.client.store.DecoyData;
import com.e2ee.client.store.LocalVault;
import com.e2ee.common.Envelope;
import com.e2ee.common.TlsSocketFactory;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;
import com.e2ee.server.AccountStore;
import com.e2ee.server.ChatServer;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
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
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * Account login screen (Phase J4).
 * Derives the client-only {@code loginSecret}, authenticates with the server, unlocks the local
 * AES-GCM vault under {@code %USERPROFILE%\.e2ee-chat\<username>\}, or prompts {@link NewDeviceDialog}
 * before generating new keys on a fresh machine.
 */
public final class LoginFrame extends JFrame {

    private static final long serialVersionUID = 1L;

    private final JTextField hostField;
    private final JTextField portField;
    private final JTextField usernameField = new JTextField(20);
    private final JPasswordField passwordField = new JPasswordField(20);
    private final JTextField roomField;
    private final JCheckBox tlsCheckBox = new JCheckBox("Use TLS (SSL) for server connection");
    private final JButton p2pButton = new JButton("P2P LAN Mode");
    private final JButton loginButton = new JButton("Log In");
    private final JButton registerButton = new JButton("Register");
    private final JLabel statusLabel = new JLabel(" ");

    private ModernUi.AmbientPanel ambientRoot;
    private JLabel topBrandLabel;
    private JLabel titleLabel;
    private JLabel subtitleLabel;
    private final List<JLabel> fieldLabels = new ArrayList<>();
    private Runnable themeUnsub;

    public LoginFrame() {
        this("127.0.0.1", String.valueOf(ChatServer.DEFAULT_PORT), "general",
                TlsSocketFactory.ClientTlsConfig.fromProperties().enabled());
    }

    public LoginFrame(String host, String port, String room) {
        this(host, port, room, TlsSocketFactory.ClientTlsConfig.fromProperties().enabled());
    }

    public LoginFrame(String host, String port, String room, boolean tlsEnabled) {
        super("E2EE Chat - Log In");
        this.hostField = new JTextField(host == null || host.isBlank() ? "127.0.0.1" : host, 22);
        this.portField = new JTextField(
                port == null || port.isBlank() ? String.valueOf(ChatServer.DEFAULT_PORT) : port, 22);
        this.roomField = new JTextField(room == null || room.isBlank() ? "general" : room, 22);
        this.tlsCheckBox.setSelected(tlsEnabled);

        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setResizable(false);
        buildUi();
        applyTheme(ThemeManager.current());
        themeUnsub = ThemeManager.onThemeChanged(this::applyTheme);
        pack();
        setLocationRelativeTo(null);
    }

    @Override
    public void dispose() {
        if (themeUnsub != null) {
            themeUnsub.run();
            themeUnsub = null;
        }
        super.dispose();
    }

    private void buildUi() {
        ambientRoot = new ModernUi.AmbientPanel(false);
        ambientRoot.setLayout(new BorderLayout(0, 14));
        ambientRoot.setBorder(BorderFactory.createEmptyBorder(18, 24, 24, 24));

        JPanel topBar = new JPanel(new BorderLayout(10, 0));
        topBar.setOpaque(false);
        topBrandLabel = new JLabel("E2EE Messenger");
        topBrandLabel.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(14f));
        JPanel brandWrap = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        brandWrap.setOpaque(false);
        brandWrap.add(new ModernUi.ShieldEmblem(22));
        brandWrap.add(topBrandLabel);
        topBar.add(brandWrap, BorderLayout.WEST);

        JPanel themeWrap = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        themeWrap.setOpaque(false);
        ModernUi.ThemeSelector themeSelector = new ModernUi.ThemeSelector(true);
        themeSelector.setPreferredSize(new Dimension(156, 28));
        themeWrap.add(themeSelector);
        topBar.add(themeWrap, BorderLayout.EAST);
        ambientRoot.add(topBar, BorderLayout.NORTH);

        ModernUi.ModernCardPanel card = new ModernUi.ModernCardPanel(18, true, true);
        card.setLayout(new BorderLayout(0, 16));
        card.setBorder(BorderFactory.createEmptyBorder(24, 26, 22, 26));

        JPanel hero = new JPanel();
        hero.setLayout(new BoxLayout(hero, BoxLayout.Y_AXIS));
        hero.setOpaque(false);

        ModernUi.ShieldEmblem shield = new ModernUi.ShieldEmblem(48);
        shield.setAlignmentX(Component.CENTER_ALIGNMENT);
        hero.add(shield);
        hero.add(Box.createVerticalStrut(10));

        titleLabel = new JLabel("Sign In to Encrypted Vault");
        titleLabel.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(Font.BOLD, 18f));
        titleLabel.setAlignmentX(Component.CENTER_ALIGNMENT);
        hero.add(titleLabel);
        hero.add(Box.createVerticalStrut(4));

        subtitleLabel = new JLabel("PBKDF2 Blind Auth  •  RSA-2048 + AES-256-GCM + ECDSA P-256");
        subtitleLabel.setFont(DarkTheme.UI_FONT.deriveFont(12f));
        subtitleLabel.setAlignmentX(Component.CENTER_ALIGNMENT);
        hero.add(subtitleLabel);
        card.add(hero, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        addRow(form, gbc, 0, "Server Host:", hostField);
        addRow(form, gbc, 1, "Server Port:", portField);
        addRow(form, gbc, 2, "Username:", usernameField);
        addRow(form, gbc, 3, "Password:", passwordField);
        addRow(form, gbc, 4, "Initial Room:", roomField);

        ModernUi.styleCheckBox(tlsCheckBox, null);
        tlsCheckBox.setToolTipText(
                "Optional SSLSocket TLS (uses -De2ee.tls.truststore if set, otherwise accepts self-signed dev cert)");
        gbc.gridx = 1;
        gbc.gridy = 5;
        gbc.weightx = 1.0;
        form.add(tlsCheckBox, gbc);
        card.add(form, BorderLayout.CENTER);

        ModernUi.styleButton(p2pButton, DarkTheme.ButtonStyle.SECONDARY, new Insets(7, 13, 7, 13));
        p2pButton.setToolTipText(
                "Start offline Direct P2P LAN chat without a central server (password optional)");
        p2pButton.addActionListener(e -> onP2pLanMode());

        ModernUi.styleButton(loginButton, DarkTheme.ButtonStyle.PRIMARY, new Insets(7, 18, 7, 18));
        loginButton.addActionListener(e -> onLogin());
        getRootPane().setDefaultButton(loginButton);

        ModernUi.styleButton(registerButton, DarkTheme.ButtonStyle.SECONDARY, new Insets(7, 14, 7, 14));
        registerButton.addActionListener(e -> {
            new RegisterFrame(
                    hostField.getText().trim(),
                    portField.getText().trim(),
                    roomField.getText().trim(),
                    tlsCheckBox.isSelected()).setVisible(true);
            dispose();
        });

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.setOpaque(false);
        buttons.add(p2pButton);
        buttons.add(registerButton);
        buttons.add(loginButton);

        JPanel footer = new JPanel(new BorderLayout(10, 6));
        footer.setOpaque(false);
        statusLabel.setFont(DarkTheme.UI_FONT.deriveFont(12f));
        footer.add(statusLabel, BorderLayout.WEST);
        footer.add(buttons, BorderLayout.EAST);
        card.add(footer, BorderLayout.SOUTH);

        JPanel centerWrap = new JPanel(new GridBagLayout());
        centerWrap.setOpaque(false);
        centerWrap.add(card);
        ambientRoot.add(centerWrap, BorderLayout.CENTER);

        setContentPane(ambientRoot);
    }

    private void addRow(JPanel panel, GridBagConstraints gbc, int row, String label, JTextField field) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.weightx = 0;
        JLabel lbl = new JLabel(label);
        lbl.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(12.5f));
        fieldLabels.add(lbl);
        panel.add(lbl, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        ModernUi.styleTextInput(field);
        panel.add(field, gbc);
    }

    private void applyTheme(ThemePalette p) {
        if (ambientRoot != null) {
            ambientRoot.syncAnimationWithTheme();
        }
        if (topBrandLabel != null) {
            topBrandLabel.setForeground(p.textPrimary);
        }
        if (titleLabel != null) {
            titleLabel.setForeground(p.textPrimary);
        }
        if (subtitleLabel != null) {
            subtitleLabel.setForeground(p.textMuted);
        }
        for (JLabel lbl : fieldLabels) {
            lbl.setForeground(p.textPrimary);
        }
        statusLabel.setForeground(p.textMuted);
        ModernUi.styleCheckBox(tlsCheckBox, null);
        ModernUi.styleTextInput(hostField);
        ModernUi.styleTextInput(portField);
        ModernUi.styleTextInput(usernameField);
        ModernUi.styleTextInput(passwordField);
        ModernUi.styleTextInput(roomField);
        repaint();
    }

    private void onLogin() {
        String host = hostField.getText().trim();
        String portText = portField.getText().trim();
        String username = usernameField.getText().trim();
        String room = roomField.getText().trim();
        char[] password = passwordField.getPassword();

        if (host.isEmpty()) {
            zero(password);
            showError("Host must not be empty.");
            return;
        }
        int port;
        try {
            port = Integer.parseInt(portText);
        } catch (NumberFormatException ex) {
            zero(password);
            showError("Port must be a valid integer between 1 and 65535.");
            return;
        }
        if (port <= 0 || port > 65535) {
            zero(password);
            showError("Port must be between 1 and 65535.");
            return;
        }
        if (!AccountStore.isValidUsername(username)) {
            zero(password);
            showError("Invalid username or password.");
            return;
        }
        if (password.length == 0) {
            zero(password);
            showError("Password must not be empty.");
            return;
        }
        if (!Envelope.isValidRoomId(room)) {
            zero(password);
            showError("Invalid room ID.");
            return;
        }

        String canonical = username.toLowerCase(Locale.ROOT);
        TlsSocketFactory.ClientTlsConfig tlsConfig = resolveTlsConfig();
        setBusy(true, "Authenticating...");

        SwingWorker<Void, Void> worker = new SwingWorker<>() {
            private AuthClient.LoginResult loginResult;
            private AccountStorage storage;
            private AccountStorage.UnlockedAccount unlocked;
            private DecoyData.DecoySession decoySession;
            private boolean needsNewDevice;
            private boolean serverKeysDiffer;
            private Exception failure;

            @Override
            protected Void doInBackground() {
                try {
                    storage = new AccountStorage(canonical);
                    LocalVault.DuressRecord duressRecord = storage.loadDuressRecord();

                    // Always run BOTH PBKDF2 derivations before touching network or disk.
                    AuthCrypto.LoginPasswordCheck pwCheck =
                            AuthCrypto.evaluateLoginPasswords(password, canonical, duressRecord);
                    if (pwCheck.duressMatch()) {
                        storage.wipeAccountDirectory();
                        decoySession = DecoyData.create(canonical);
                        return null;
                    }

                    loginResult = AuthClient.login(host, port, canonical, pwCheck.loginSecret(), tlsConfig);

                    if (!storage.exists()) {
                        needsNewDevice = true;
                        return null;
                    }

                    try {
                        unlocked = storage.unlock(password);
                    } catch (LocalVault.WrongVaultPasswordException wrongPw) {
                        AuthClient.logout(host, port, loginResult.token(), tlsConfig);
                        throw wrongPw;
                    }

                    String localRsaB64 = Base64.getEncoder().encodeToString(
                            Rsa.encodePublicKey(unlocked.rsaKeyPair().getPublic()));
                    String localEcdsaB64 = Base64.getEncoder().encodeToString(
                            Signing.encodePublicKey(unlocked.ecdsaKeyPair().getPublic()));
                    if (!localRsaB64.equals(loginResult.rsaPublicKeyB64())
                            || !localEcdsaB64.equals(loginResult.ecdsaPublicKeyB64())) {
                        serverKeysDiffer = true;
                    }
                } catch (Exception ex) {
                    failure = ex;
                }
                return null;
            }

            @Override
            protected void done() {
                setBusy(false, " ");
                if (failure != null) {
                    zero(password);
                    showError(failure.getMessage());
                    return;
                }

                if (decoySession != null) {
                    zero(password);
                    new ChatFrame(decoySession).setVisible(true);
                    dispose();
                    return;
                }

                if (needsNewDevice) {
                    boolean confirmed = NewDeviceDialog.prompt(
                            LoginFrame.this, canonical, NewDeviceDialog.Mode.NEW_DEVICE);
                    if (!confirmed) {
                        zero(password);
                        AuthClient.logout(host, port, loginResult.token(), tlsConfig);
                        return;
                    }
                    completeNewDeviceSetup(
                            host, port, canonical, room, loginResult.token(), storage, password, tlsConfig);
                    return;
                }

                zero(password);
                if (serverKeysDiffer) {
                    boolean confirmed = NewDeviceDialog.prompt(
                            LoginFrame.this, canonical, NewDeviceDialog.Mode.KEYS_REPLACED);
                    if (!confirmed) {
                        AuthClient.logout(host, port, loginResult.token(), tlsConfig);
                        return;
                    }
                    completeReplaceServerKeys(
                            host, port, canonical, room, loginResult.token(), storage, unlocked, tlsConfig);
                    return;
                }

                openChat(host, port, canonical, room, loginResult.token(), storage, unlocked, tlsConfig);
            }
        };
        worker.execute();
    }

    private void completeNewDeviceSetup(
            String host,
            int port,
            String username,
            String room,
            String token,
            AccountStorage storage,
            char[] password,
            TlsSocketFactory.ClientTlsConfig tlsConfig) {
        setBusy(true, "Creating new keys...");
        SwingWorker<AccountStorage.UnlockedAccount, Void> worker = new SwingWorker<>() {
            private Exception failure;

            @Override
            protected AccountStorage.UnlockedAccount doInBackground() {
                try {
                    KeyPair rsa = Rsa.generateKeyPair();
                    KeyPair ecdsa = Signing.generateKeyPair();
                    String rsaB64 = Base64.getEncoder().encodeToString(Rsa.encodePublicKey(rsa.getPublic()));
                    String ecdsaB64 = Base64.getEncoder().encodeToString(Signing.encodePublicKey(ecdsa.getPublic()));
                    AuthClient.replaceKeys(host, port, token, rsaB64, ecdsaB64, tlsConfig);
                    return storage.initializeNew(password, rsa, ecdsa);
                } catch (Exception ex) {
                    failure = ex;
                    return null;
                } finally {
                    zero(password);
                }
            }

            @Override
            protected void done() {
                setBusy(false, " ");
                if (failure != null) {
                    AuthClient.logout(host, port, token, tlsConfig);
                    showError("New device setup failed: " + failure.getMessage());
                    return;
                }
                try {
                    openChat(host, port, username, room, token, storage, get(), tlsConfig);
                } catch (Exception ex) {
                    showError("Failed to open chat: " + ex.getMessage());
                }
            }
        };
        worker.execute();
    }

    private void completeReplaceServerKeys(
            String host,
            int port,
            String username,
            String room,
            String token,
            AccountStorage storage,
            AccountStorage.UnlockedAccount unlocked,
            TlsSocketFactory.ClientTlsConfig tlsConfig) {
        setBusy(true, "Updating server keys...");
        SwingWorker<Void, Void> worker = new SwingWorker<>() {
            private Exception failure;

            @Override
            protected Void doInBackground() {
                try {
                    String rsaB64 = Base64.getEncoder().encodeToString(
                            Rsa.encodePublicKey(unlocked.rsaKeyPair().getPublic()));
                    String ecdsaB64 = Base64.getEncoder().encodeToString(
                            Signing.encodePublicKey(unlocked.ecdsaKeyPair().getPublic()));
                    AuthClient.replaceKeys(host, port, token, rsaB64, ecdsaB64, tlsConfig);
                } catch (Exception ex) {
                    failure = ex;
                }
                return null;
            }

            @Override
            protected void done() {
                setBusy(false, " ");
                if (failure != null) {
                    AuthClient.logout(host, port, token, tlsConfig);
                    showError("Failed to update server keys: " + failure.getMessage());
                    return;
                }
                openChat(host, port, username, room, token, storage, unlocked, tlsConfig);
            }
        };
        worker.execute();
    }

    private void openChat(
            String host,
            int port,
            String username,
            String room,
            String token,
            AccountStorage storage,
            AccountStorage.UnlockedAccount unlocked,
            TlsSocketFactory.ClientTlsConfig tlsConfig) {
        ChatClient client = new ChatClient(host, port, username, token, tlsConfig);
        ChatFrame chatFrame = new ChatFrame(client, room, storage, unlocked);
        chatFrame.setVisible(true);
        dispose();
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

    private void onP2pLanMode() {
        String username = usernameField.getText().trim();
        char[] password = passwordField.getPassword();
        if (!AccountStore.isValidUsername(username)) {
            zero(password);
            showError("Enter a username (3-32 letters, digits, or underscores) to start P2P LAN Mode.");
            usernameField.requestFocusInWindow();
            return;
        }
        String canonical = username.toLowerCase(Locale.ROOT);
        setBusy(true, "Starting P2P LAN Mode...");

        SwingWorker<Void, Void> worker = new SwingWorker<>() {
            private AccountStorage storage;
            private AccountStorage.UnlockedAccount unlocked;
            private DecoyData.DecoySession decoySession;
            private Exception failure;

            @Override
            protected Void doInBackground() {
                try {
                    if (password.length > 0) {
                        AccountStorage candidate = new AccountStorage(canonical);
                        LocalVault.DuressRecord duressRecord = candidate.loadDuressRecord();
                        if (duressRecord != null) {
                            AuthCrypto.LoginPasswordCheck pwCheck =
                                    AuthCrypto.evaluateLoginPasswords(password, canonical, duressRecord);
                            if (pwCheck.duressMatch()) {
                                candidate.wipeAccountDirectory();
                                decoySession = DecoyData.create(canonical);
                                return null;
                            }
                        }
                        if (candidate.exists()) {
                            storage = candidate;
                            unlocked = candidate.unlock(password);
                        }
                    }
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
                if (decoySession != null) {
                    new ChatFrame(decoySession).setVisible(true);
                    dispose();
                    return;
                }
                new ChatFrame(canonical, storage, unlocked).setVisible(true);
                dispose();
            }
        };
        worker.execute();
    }

    private void setBusy(boolean busy, String status) {
        p2pButton.setEnabled(!busy);
        loginButton.setEnabled(!busy);
        registerButton.setEnabled(!busy);
        statusLabel.setText(status);
    }

    private void showError(String message) {
        JOptionPane.showMessageDialog(this, message, "Login Error", JOptionPane.ERROR_MESSAGE);
    }

    private static void zero(char[]... arrays) {
        for (char[] arr : arrays) {
            if (arr != null) {
                Arrays.fill(arr, '\0');
            }
        }
    }
}
