package com.e2ee.client.ui;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;

/**
 * Confirmation dialog shown when logging into an existing account on a device without local keys
 * (or when server keys differ from local keys). New keys are created/replaced ONLY after explicit
 * user confirmation.
 */
public final class NewDeviceDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    public enum Mode {
        NEW_DEVICE,
        KEYS_REPLACED
    }

    private boolean confirmed;

    private NewDeviceDialog(JFrame owner, String username, Mode mode) {
        super(owner, mode == Mode.NEW_DEVICE ? "New Device Key Setup" : "Account Keys Differ", true);
        setMinimumSize(new Dimension(480, 230));
        setResizable(false);
        buildUi(username, mode);
        pack();
        setLocationRelativeTo(owner);
    }

    public static boolean prompt(JFrame owner, String username, Mode mode) {
        NewDeviceDialog dialog = new NewDeviceDialog(owner, username, mode);
        dialog.setVisible(true);
        return dialog.confirmed;
    }

    private void buildUi(String username, Mode mode) {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBackground(DarkTheme.BG_PANEL);
        root.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        JLabel header = new JLabel(mode == Mode.NEW_DEVICE
                ? "New Device Detected for @" + username
                : "Server Keys Differ for @" + username);
        header.setOpaque(true);
        header.setBackground(DarkTheme.WARNING_BG);
        header.setForeground(DarkTheme.WARNING_FG);
        header.setFont(DarkTheme.UI_FONT_BOLD);
        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.WARNING_FG, 1),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        root.add(header, BorderLayout.NORTH);

        String message = mode == Mode.NEW_DEVICE
                ? "This device has no local identity keys for '" + username + "'.\n\n"
                        + "Continuing will generate new RSA-2048 and ECDSA P-256 keys, encrypt them "
                        + "into a new local vault, and replace your old public keys on the server.\n\n"
                        + "Your contacts will see a key-change security alert and must accept the new key."
                : "The public keys stored on the server for '" + username + "' do not match this "
                        + "device's local vault keys (another device may have replaced them).\n\n"
                        + "Do you want to update the server directory with this device's keys?";

        JTextArea body = new JTextArea(message);
        body.setEditable(false);
        body.setLineWrap(true);
        body.setWrapStyleWord(true);
        body.setFocusable(false);
        body.setBackground(DarkTheme.BG_PANEL);
        body.setForeground(DarkTheme.TEXT_PRIMARY);
        body.setFont(DarkTheme.UI_FONT);
        root.add(body, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setBackground(DarkTheme.BG_PANEL);

        JButton cancelBtn = new JButton("Log Out / Cancel");
        DarkTheme.styleButton(cancelBtn, DarkTheme.ButtonStyle.SECONDARY);
        cancelBtn.addActionListener(e -> {
            confirmed = false;
            dispose();
        });

        JButton confirmBtn = new JButton(mode == Mode.NEW_DEVICE
                ? "Create New Keys & Continue"
                : "Use This Device's Keys");
        DarkTheme.styleButton(confirmBtn, DarkTheme.ButtonStyle.PRIMARY);
        confirmBtn.addActionListener(e -> {
            confirmed = true;
            dispose();
        });

        footer.add(cancelBtn);
        footer.add(confirmBtn);
        root.add(footer, BorderLayout.SOUTH);
        setContentPane(root);
    }
}
