package com.e2ee.client.ui;

import com.e2ee.client.ChatClient;
import com.e2ee.client.ChatClientListener;
import com.e2ee.common.Control;
import com.e2ee.common.Envelope;

import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.List;

/**
 * Phase J1 chat window.
 *
 * <p>TEMPORARY PLAINTEXT NOTICE: Outgoing and incoming text payloads in Phase J1 carry raw UTF-8
 * bytes with empty crypto fields so networking and room relay can be tested before Phase J2 adds
 * RSA-OAEP + AES-GCM + ECDSA envelope encryption.
 */
public final class ChatFrame extends JFrame implements ChatClientListener {

    private static final long serialVersionUID = 1L;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final ChatClient client;
    private volatile String currentRoom;

    private final JLabel statusLabel = new JLabel("Connecting...");
    private final JLabel roomLabel = new JLabel();
    private final JTextArea transcriptArea = new JTextArea();
    private final DefaultListModel<String> membersModel = new DefaultListModel<>();
    private final JList<String> membersList = new JList<>(membersModel);
    private final JTextField messageField = new JTextField();
    private final JTextField switchRoomField = new JTextField(12);
    private final JButton sendButton = new JButton("Send");

    public ChatFrame(ChatClient client, String initialRoom) {
        super("E2EE Chat (TEMPORARY PLAINTEXT - Phase J1) - " + client.getDisplayName());
        this.client = client;
        this.currentRoom = initialRoom;

        setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
        setMinimumSize(new Dimension(760, 500));
        buildUi();
        pack();
        setLocationRelativeTo(null);

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                client.disconnect();
            }
        });

        client.addListener(this);
        try {
            client.joinRoom(initialRoom);
        } catch (IOException ignored) {
            // Will auto-join once connected.
        }
        client.connect();
    }

    private void buildUi() {
        JPanel root = new JPanel(new BorderLayout(8, 8));
        root.setBackground(DarkTheme.BG_PANEL);
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // Top section: Temporary plaintext warning + connection/room header.
        JPanel topStack = new JPanel(new BorderLayout(0, 6));
        topStack.setBackground(DarkTheme.BG_PANEL);

        JLabel tempBanner = new JLabel(
                "TEMPORARY PLAINTEXT CHAT (Phase J1 ONLY) - Messages are NOT encrypted yet (E2EE is Phase J2)");
        tempBanner.setOpaque(true);
        tempBanner.setBackground(DarkTheme.WARNING_BG);
        tempBanner.setForeground(DarkTheme.WARNING_FG);
        tempBanner.setFont(DarkTheme.UI_FONT_BOLD);
        tempBanner.setBorder(BorderFactory.createEmptyBorder(7, 10, 7, 10));
        topStack.add(tempBanner, BorderLayout.NORTH);

        JPanel headerBar = new JPanel(new BorderLayout(8, 0));
        headerBar.setBackground(DarkTheme.BG_SURFACE);
        headerBar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(6, 10, 6, 10)));

        roomLabel.setText("User: " + client.getDisplayName() + "   |   Room: " + currentRoom);
        roomLabel.setFont(DarkTheme.UI_FONT_BOLD);
        statusLabel.setForeground(DarkTheme.TEXT_MUTED);

        JPanel leftHeader = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 0));
        leftHeader.setBackground(DarkTheme.BG_SURFACE);
        leftHeader.add(roomLabel);
        leftHeader.add(statusLabel);

        JPanel rightHeader = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        rightHeader.setBackground(DarkTheme.BG_SURFACE);
        switchRoomField.setText(currentRoom);
        JButton joinRoomBtn = new JButton("Switch Room");
        joinRoomBtn.addActionListener(e -> onSwitchRoom());
        JButton disconnectBtn = new JButton("Disconnect");
        disconnectBtn.setForeground(DarkTheme.DANGER);
        disconnectBtn.addActionListener(e -> {
            client.disconnect();
            dispose();
            new ConnectFrame().setVisible(true);
        });
        rightHeader.add(new JLabel("Room:"));
        rightHeader.add(switchRoomField);
        rightHeader.add(joinRoomBtn);
        rightHeader.add(disconnectBtn);

        headerBar.add(leftHeader, BorderLayout.WEST);
        headerBar.add(rightHeader, BorderLayout.EAST);
        topStack.add(headerBar, BorderLayout.SOUTH);
        root.add(topStack, BorderLayout.NORTH);

        // Center: message transcript.
        transcriptArea.setEditable(false);
        transcriptArea.setLineWrap(true);
        transcriptArea.setWrapStyleWord(true);
        transcriptArea.setBackground(DarkTheme.BG_PRIMARY);
        transcriptArea.setForeground(DarkTheme.TEXT_PRIMARY);
        transcriptArea.setFont(DarkTheme.MONO_FONT);
        transcriptArea.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        JScrollPane transcriptScroll = new JScrollPane(transcriptArea);
        root.add(transcriptScroll, BorderLayout.CENTER);

        // Right: room members list from PRESENCE control frames.
        JPanel sidePanel = new JPanel(new BorderLayout(0, 6));
        sidePanel.setPreferredSize(new Dimension(180, 0));
        sidePanel.setBackground(DarkTheme.BG_PANEL);
        JLabel membersHeader = new JLabel("Room Members");
        membersHeader.setFont(DarkTheme.UI_FONT_BOLD);
        membersHeader.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        sidePanel.add(membersHeader, BorderLayout.NORTH);
        membersList.setBackground(DarkTheme.BG_SURFACE);
        membersList.setForeground(DarkTheme.TEXT_PRIMARY);
        sidePanel.add(new JScrollPane(membersList), BorderLayout.CENTER);
        root.add(sidePanel, BorderLayout.EAST);

        // Bottom: plaintext message composer.
        JPanel composer = new JPanel(new BorderLayout(8, 0));
        composer.setBackground(DarkTheme.BG_PANEL);
        messageField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(6, 8, 6, 8)));
        messageField.addActionListener(e -> onSend());
        sendButton.setBackground(DarkTheme.ACCENT);
        sendButton.setForeground(DarkTheme.TEXT_PRIMARY);
        sendButton.addActionListener(e -> onSend());
        composer.add(messageField, BorderLayout.CENTER);
        composer.add(sendButton, BorderLayout.EAST);
        root.add(composer, BorderLayout.SOUTH);

        setContentPane(root);
    }

    private void onSwitchRoom() {
        String nextRoom = switchRoomField.getText().trim();
        if (!Envelope.isValidRoomId(nextRoom) || nextRoom.equals(currentRoom)) {
            return;
        }
        String oldRoom = currentRoom;
        currentRoom = nextRoom;
        roomLabel.setText("User: " + client.getDisplayName() + "   |   Room: " + currentRoom);
        membersModel.clear();
        appendSystem("Switching from room '" + oldRoom + "' to '" + nextRoom + "'");
        try {
            client.leaveRoom(oldRoom);
            client.joinRoom(nextRoom);
        } catch (IOException ex) {
            appendSystem("Failed to switch room: " + ex.getMessage());
        }
    }

    private void onSend() {
        String text = messageField.getText();
        if (text == null || text.isBlank()) {
            return;
        }
        String trimmed = text.trim();
        long now = System.currentTimeMillis();
        // TEMPORARY Phase J1 plaintext envelope; replaced by hybrid E2EE in Phase J2.
        Envelope env = new Envelope(
                Envelope.VERSION,
                "text",
                currentRoom,
                client.getDisplayName(),
                now,
                0L,
                new byte[0],
                trimmed.getBytes(StandardCharsets.UTF_8),
                Collections.emptyMap(),
                new byte[0],
                new byte[0]);
        try {
            client.sendEnvelope(env);
            messageField.setText("");
            appendChat(now, client.getDisplayName() + " (you)", trimmed);
        } catch (IOException ex) {
            appendSystem("Send failed: " + ex.getMessage());
        }
    }

    @Override
    public void onConnected() {
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText("Connected");
            statusLabel.setForeground(DarkTheme.ACCENT);
            sendButton.setEnabled(true);
            appendSystem("Connected to " + client.getHost() + ":" + client.getPort());
        });
    }

    @Override
    public void onDisconnected(String reason) {
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText("Disconnected");
            statusLabel.setForeground(DarkTheme.DANGER);
            sendButton.setEnabled(false);
            appendSystem("Disconnected: " + reason);
        });
    }

    @Override
    public void onReconnecting(int attempt, long delayMs) {
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText("Reconnecting in " + (delayMs / 1000) + "s (attempt " + attempt + ")...");
            statusLabel.setForeground(DarkTheme.WARNING_FG);
            appendSystem("Reconnecting (attempt " + attempt + ") in " + delayMs + " ms...");
        });
    }

    @Override
    public void onControl(Control control) {
        SwingUtilities.invokeLater(() -> {
            String op = control.getOp();
            if (Control.OP_PRESENCE.equals(op)) {
                String roomId = control.get("roomId");
                if (currentRoom.equals(roomId)) {
                    List<String> users = control.getPresenceUsers();
                    membersModel.clear();
                    for (String user : users) {
                        membersModel.addElement(user);
                    }
                    appendSystem("Presence [" + roomId + "]: " + String.join(", ", users));
                }
            } else if (Control.OP_ERROR.equals(op)) {
                String reason = control.get("reason");
                String roomId = control.get("roomId");
                appendSystem("Server error (" + reason + (roomId != null ? " in " + roomId : "") + ")");
            }
        });
    }

    @Override
    public void onEnvelope(Envelope envelope, byte[] rawPayload) {
        SwingUtilities.invokeLater(() -> {
            if (!currentRoom.equals(envelope.getRoomId())) {
                return;
            }
            if ("text".equals(envelope.getType())) {
                // TEMPORARY Phase J1 plaintext decode.
                String body = new String(envelope.getCt(), StandardCharsets.UTF_8);
                appendChat(envelope.getTs(), envelope.getFrom(), body);
            }
        });
    }

    @Override
    public void onError(String message) {
        SwingUtilities.invokeLater(() -> appendSystem("Error: " + message));
    }

    private void appendChat(long ts, String sender, String text) {
        String time = TIME_FMT.format(Instant.ofEpochMilli(ts));
        transcriptArea.append("[" + time + "] " + sender + ": " + text + "\n");
        transcriptArea.setCaretPosition(transcriptArea.getDocument().getLength());
    }

    private void appendSystem(String text) {
        String time = TIME_FMT.format(Instant.now());
        transcriptArea.append("[" + time + "] * " + text + "\n");
        transcriptArea.setCaretPosition(transcriptArea.getDocument().getLength());
    }
}
