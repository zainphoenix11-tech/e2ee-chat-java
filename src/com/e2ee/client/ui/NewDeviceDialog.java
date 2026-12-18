package com.e2ee.client.ui;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;

/**
 * Confirmation dialog shown when logging into an existing account on a device without local keys
 * (or when server keys differ from local keys).
 */
public final class NewDeviceDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    public enum Mode {
        NEW_DEVICE,
        KEYS_REPLACED
    }

    private boolean confirmed;
    private JPanel rootPanel;
    private JTextArea bodyArea;
    private Runnable themeUnsub;

    private NewDeviceDialog(JFrame owner, String username, Mode mode) {
        super(owner, mode == Mode.NEW_DEVICE ? "New Device Key Setup" : "Account Keys Differ", true);
        setMinimumSize(new Dimension(500, 250));
        setResizable(false);
        buildUi(username, mode);
        applyTheme(ThemeManager.current());
        themeUnsub = ThemeManager.onThemeChanged(this::applyTheme);
        pack();
        setLocationRelativeTo(owner);
    }

    @Override
    public void dispose() {
        if (themeUnsub != null) {
            themeUnsub.run();
            themeUnsub = null;
        }
        super.dispose();
    }

    public static boolean prompt(JFrame owner, String username, Mode mode) {
        NewDeviceDialog dialog = new NewDeviceDialog(owner, username, mode);
        dialog.setVisible(true);
        return dialog.confirmed;
    }

    private void buildUi(String username, Mode mode) {
        rootPanel = new JPanel(new BorderLayout(10, 12));
        rootPanel.setBorder(BorderFactory.createEmptyBorder(16, 18, 16, 18));

        ModernUi.PillBadge header = new ModernUi.PillBadge(
                mode == Mode.NEW_DEVICE
                        ? "New Device Detected for @" + username
                        : "Server Keys Differ for @" + username,
                ModernUi.PillBadge.Tone.WARNING,
                true);
        header.setFont(DarkTheme.UI_FONT_BOLD);
        rootPanel.add(header, BorderLayout.NORTH);

        ModernUi.ModernCardPanel card = new ModernUi.ModernCardPanel(14, true);
        card.setLayout(new BorderLayout());
        card.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        String message = mode == Mode.NEW_DEVICE
                ? "This device has no local identity keys for '" + username + "'.\n\n"
                        + "Continuing will generate new RSA-2048 and ECDSA P-256 keys, encrypt them "
                        + "into a new local vault, and replace your old public keys on the server.\n\n"
                        + "Your contacts will see a key-change security alert and must accept the new key."
                : "The public keys stored on the server for '" + username + "' do not match this "
                        + "device's local vault keys (another device may have replaced them).\n\n"
                        + "Do you want to update the server directory with this device's keys?";

        bodyArea = new JTextArea(message);
        bodyArea.setEditable(false);
        bodyArea.setLineWrap(true);
        bodyArea.setWrapStyleWord(true);
        bodyArea.setFocusable(false);
        bodyArea.setOpaque(false);
        bodyArea.setFont(DarkTheme.UI_FONT);
        card.add(bodyArea, BorderLayout.CENTER);
        rootPanel.add(card, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setOpaque(false);

        JButton cancelBtn = new JButton("Log Out / Cancel");
        ModernUi.styleButton(cancelBtn, DarkTheme.ButtonStyle.SECONDARY);
        cancelBtn.addActionListener(e -> {
            confirmed = false;
            dispose();
        });

        JButton confirmBtn = new JButton(mode == Mode.NEW_DEVICE
                ? "Create New Keys & Continue"
                : "Use This Device's Keys");
        ModernUi.styleButton(confirmBtn, DarkTheme.ButtonStyle.PRIMARY);
        confirmBtn.addActionListener(e -> {
            confirmed = true;
            dispose();
        });

        footer.add(cancelBtn);
        footer.add(confirmBtn);
        rootPanel.add(footer, BorderLayout.SOUTH);
        setContentPane(rootPanel);
    }

    private void applyTheme(ThemePalette p) {
        if (rootPanel != null) {
            rootPanel.setBackground(p.canvasBg);
        }
        if (bodyArea != null) {
            bodyArea.setForeground(p.textPrimary);
        }
        repaint();
    }
}
