package com.e2ee.client.ui;

import com.e2ee.client.ChatClient;
import com.e2ee.common.Envelope;
import com.e2ee.server.ChatServer;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTextField;
import java.awt.BorderLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;

/**
 * Phase J1 connection screen collecting host, port, display name, and initial room.
 */
public final class ConnectFrame extends JFrame {

    private static final long serialVersionUID = 1L;

    private final JTextField hostField = new JTextField("127.0.0.1", 20);
    private final JTextField portField = new JTextField(String.valueOf(ChatServer.DEFAULT_PORT), 20);
    private final JTextField nameField = new JTextField("alice", 20);
    private final JTextField roomField = new JTextField("general", 20);

    public ConnectFrame() {
        super("E2EE Chat - Connect");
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

        JLabel banner = new JLabel("E2EE Chat (RSA-2048 OAEP + AES-256-GCM + ECDSA P-256)");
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
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        addRow(form, gbc, 0, "Server Host:", hostField);
        addRow(form, gbc, 1, "Server Port:", portField);
        addRow(form, gbc, 2, "Display Name:", nameField);
        addRow(form, gbc, 3, "Room ID:", roomField);

        root.add(form, BorderLayout.CENTER);

        JButton connectBtn = new JButton("Connect");
        connectBtn.setBackground(DarkTheme.ACCENT);
        connectBtn.setForeground(DarkTheme.TEXT_PRIMARY);
        connectBtn.addActionListener(e -> onConnect());
        getRootPane().setDefaultButton(connectBtn);

        JPanel footer = new JPanel(new BorderLayout());
        footer.setBackground(DarkTheme.BG_PANEL);
        footer.add(connectBtn, BorderLayout.EAST);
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
