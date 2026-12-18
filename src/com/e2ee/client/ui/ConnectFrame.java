package com.e2ee.client.ui;

import com.e2ee.client.ChatClient;
import com.e2ee.common.Envelope;
import com.e2ee.server.ChatServer;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTextField;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.List;

/**
 * Phase J1 connection screen collecting host, port, display name, and initial room.
 */
public final class ConnectFrame extends JFrame {

    private static final long serialVersionUID = 1L;

    private final JTextField hostField = new JTextField("127.0.0.1", 22);
    private final JTextField portField = new JTextField(String.valueOf(ChatServer.DEFAULT_PORT), 22);
    private final JTextField nameField = new JTextField("alice", 22);
    private final JTextField roomField = new JTextField("general", 22);

    private ModernUi.AmbientPanel ambientRoot;
    private JLabel topBrandLabel;
    private JLabel titleLabel;
    private JLabel subtitleLabel;
    private final List<JLabel> fieldLabels = new ArrayList<>();
    private Runnable themeUnsub;

    public ConnectFrame() {
        super("E2EE Chat - Connect");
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

        ModernUi.ThemeSelector themeSelector = new ModernUi.ThemeSelector(true);
        themeSelector.setPreferredSize(new Dimension(156, 28));
        JPanel themeWrap = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        themeWrap.setOpaque(false);
        themeWrap.add(themeSelector);
        topBar.add(themeWrap, BorderLayout.EAST);
        ambientRoot.add(topBar, BorderLayout.NORTH);

        ModernUi.ModernCardPanel card = new ModernUi.ModernCardPanel(18, true, true);
        card.setLayout(new BorderLayout(0, 16));
        card.setBorder(BorderFactory.createEmptyBorder(24, 26, 22, 26));

        JPanel hero = new JPanel();
        hero.setLayout(new BoxLayout(hero, BoxLayout.Y_AXIS));
        hero.setOpaque(false);

        ModernUi.ShieldEmblem shield = new ModernUi.ShieldEmblem(46);
        shield.setAlignmentX(Component.CENTER_ALIGNMENT);
        hero.add(shield);
        hero.add(Box.createVerticalStrut(10));

        titleLabel = new JLabel("Quick Connect");
        titleLabel.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(Font.BOLD, 18f));
        titleLabel.setAlignmentX(Component.CENTER_ALIGNMENT);
        hero.add(titleLabel);
        hero.add(Box.createVerticalStrut(4));

        subtitleLabel = new JLabel("RSA-2048 OAEP  •  AES-256-GCM  •  ECDSA P-256");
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
        addRow(form, gbc, 2, "Display Name:", nameField);
        addRow(form, gbc, 3, "Room ID:", roomField);
        card.add(form, BorderLayout.CENTER);

        JButton connectBtn = new JButton("Connect");
        ModernUi.styleButton(connectBtn, DarkTheme.ButtonStyle.PRIMARY, new Insets(7, 18, 7, 18));
        connectBtn.addActionListener(e -> onConnect());
        getRootPane().setDefaultButton(connectBtn);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        footer.setOpaque(false);
        footer.add(connectBtn);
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
        ModernUi.styleTextInput(hostField);
        ModernUi.styleTextInput(portField);
        ModernUi.styleTextInput(nameField);
        ModernUi.styleTextInput(roomField);
        repaint();
    }

    private void onConnect() {
        String host = hostField.getText().trim();
        String portText = portField.getText().trim();
        String name = nameField.getText().trim();
        String room = roomField.getText().trim();

        if (host.isEmpty()) {
            showError("Host must not be empty.");
            return;
        }
        int port;
        try {
            port = Integer.parseInt(portText);
        } catch (NumberFormatException ex) {
            showError("Port must be a valid integer between 1 and 65535.");
            return;
        }
        if (port <= 0 || port > 65535) {
            showError("Port must be between 1 and 65535.");
            return;
        }
        if (!Envelope.isValidIdentifier(name)) {
            showError("Display name must be 1 to " + Envelope.MAX_ID_LENGTH + " characters.");
            return;
        }
        if (!Envelope.isValidRoomId(room)) {
            showError("Room ID is invalid or too long.");
            return;
        }

        ChatClient client = new ChatClient(host, port, name);
        ChatFrame chatFrame = new ChatFrame(client, room);
        chatFrame.setVisible(true);
        dispose();
    }

    private void showError(String message) {
        JOptionPane.showMessageDialog(this, message, "Validation Error", JOptionPane.ERROR_MESSAGE);
    }
}
