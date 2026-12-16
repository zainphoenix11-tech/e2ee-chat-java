package com.e2ee.client.ui;

import com.e2ee.client.ChatClient;
import com.e2ee.client.ChatClientListener;
import com.e2ee.client.E2eeSession;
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
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * End-to-End Encrypted chat window (Phase J2).
 *
 * <p>Generates RSA-2048 OAEP + ECDSA P-256 identity keys on startup, exchanges signed {@code hello}
 * envelopes on room join, pins peer keys in {@link com.e2ee.crypto.Keybook}, and encrypts every
 * message per-recipient with AES-256-GCM + RSA-OAEP + ECDSA P-256.
 */
public final class ChatFrame extends JFrame implements ChatClientListener {

    private static final long serialVersionUID = 1L;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final ChatClient client;
    private final E2eeSession session;
    private final Set<String> currentRoomMembers = new LinkedHashSet<>();
    private volatile String currentRoom;

    private final JLabel e2eeBanner = new JLabel();
    private final JLabel statusLabel = new JLabel("Connecting...");
    private final JLabel roomLabel = new JLabel();
    private final JTextArea transcriptArea = new JTextArea();
    private final DefaultListModel<String> membersModel = new DefaultListModel<>();
    private final JList<String> membersList = new JList<>(membersModel);
    private final JTextField messageField = new JTextField();
    private final JTextField switchRoomField = new JTextField(12);
    private final JButton sendButton = new JButton("Send");
    private final ServerInspectorDialog inspectorDialog;

    public ChatFrame(ChatClient client, String initialRoom) {
        super("E2EE Chat - " + client.getDisplayName());
        this.client = client;
        this.session = new E2eeSession(client.getDisplayName());
        this.currentRoom = initialRoom;
        this.inspectorDialog = new ServerInspectorDialog(this);

        setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
        setMinimumSize(new Dimension(860, 540));
        buildUi();
        updateE2eeBanner();
        pack();
        setLocationRelativeTo(null);

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                inspectorDialog.dispose();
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

        // Top section: E2EE security status + connection/room header.
        JPanel topStack = new JPanel(new BorderLayout(0, 6));
        topStack.setBackground(DarkTheme.BG_PANEL);

        e2eeBanner.setOpaque(true);
        e2eeBanner.setBackground(DarkTheme.BG_SURFACE);
        e2eeBanner.setForeground(DarkTheme.ACCENT);
        e2eeBanner.setFont(DarkTheme.UI_FONT_BOLD);
        e2eeBanner.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(7, 10, 7, 10)));
        topStack.add(e2eeBanner, BorderLayout.NORTH);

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
        JButton inspectorBtn = new JButton("What Server Sees");
        inspectorBtn.addActionListener(e -> {
            inspectorDialog.setVisible(true);
            inspectorDialog.toFront();
        });
        JButton disconnectBtn = new JButton("Disconnect");
        disconnectBtn.setForeground(DarkTheme.DANGER);
        disconnectBtn.addActionListener(e -> {
            inspectorDialog.dispose();
            client.disconnect();
            dispose();
            new ConnectFrame().setVisible(true);
        });
        rightHeader.add(new JLabel("Room:"));
        rightHeader.add(switchRoomField);
        rightHeader.add(joinRoomBtn);
        rightHeader.add(inspectorBtn);
        rightHeader.add(disconnectBtn);

        headerBar.add(leftHeader, BorderLayout.WEST);
        headerBar.add(rightHeader, BorderLayout.EAST);
        topStack.add(headerBar, BorderLayout.SOUTH);
        root.add(topStack, BorderLayout.NORTH);

        // Center: decrypted message transcript.
        transcriptArea.setEditable(false);
        transcriptArea.setLineWrap(true);
        transcriptArea.setWrapStyleWord(true);
        transcriptArea.setBackground(DarkTheme.BG_PRIMARY);
        transcriptArea.setForeground(DarkTheme.TEXT_PRIMARY);
        transcriptArea.setFont(DarkTheme.MONO_FONT);
        transcriptArea.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        root.add(new JScrollPane(transcriptArea), BorderLayout.CENTER);

        // Right: room members list from PRESENCE control frames.
        JPanel sidePanel = new JPanel(new BorderLayout(0, 6));
        sidePanel.setPreferredSize(new Dimension(190, 0));
        sidePanel.setBackground(DarkTheme.BG_PANEL);
        JLabel membersHeader = new JLabel("Room Members");
        membersHeader.setFont(DarkTheme.UI_FONT_BOLD);
        membersHeader.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        sidePanel.add(membersHeader, BorderLayout.NORTH);
        membersList.setBackground(DarkTheme.BG_SURFACE);
        membersList.setForeground(DarkTheme.TEXT_PRIMARY);
        sidePanel.add(new JScrollPane(membersList), BorderLayout.CENTER);
        root.add(sidePanel, BorderLayout.EAST);

        // Bottom: message composer.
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
        currentRoomMembers.clear();
        session.clearRoomHelloState(oldRoom);
        roomLabel.setText("User: " + client.getDisplayName() + "   |   Room: " + currentRoom);
        membersModel.clear();
        updateE2eeBanner();
        appendSystem("Switching from room '" + oldRoom + "' to '" + nextRoom + "'");
        try {
            client.leaveRoom(oldRoom);
            client.joinRoom(nextRoom);
            if (client.isConnected()) {
                sendHelloForRoom(nextRoom);
            }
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
        Map<String, PublicKey> recipients = session.resolveRecipientKeys(currentRoomMembers);
        if (recipients.isEmpty()) {
            appendSystem("Cannot send encrypted message: waiting for at least one peer's hello keys in '"
                    + currentRoom + "'.");
            return;
        }
        try {
            Envelope env = session.encryptText(currentRoom, trimmed, currentRoomMembers);
            client.sendEnvelope(env);
            messageField.setText("");
            appendChat(env.getTs(), client.getDisplayName() + " (you)", trimmed);
        } catch (GeneralSecurityException | IOException ex) {
            appendSystem("Encrypted send failed: " + ex.getMessage());
        }
    }

    private void sendHelloForRoom(String roomId) {
        try {
            Envelope hello = session.createHello(roomId);
            client.sendEnvelope(hello);
        } catch (GeneralSecurityException | IOException ex) {
            appendSystem("Failed to send hello in '" + roomId + "': " + ex.getMessage());
        }
    }

    private void updateE2eeBanner() {
        int pinnedInRoom = session.resolveRecipientKeys(currentRoomMembers).size();
        e2eeBanner.setText(
                "E2EE Active (RSA-2048 OAEP + AES-256-GCM + ECDSA P-256)   |   Pinned room peers: "
                        + pinnedInRoom);
    }

    @Override
    public void onConnected() {
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText("Connected");
            statusLabel.setForeground(DarkTheme.ACCENT);
            sendButton.setEnabled(true);
            appendSystem("Connected to " + client.getHost() + ":" + client.getPort()
                    + " (generated RSA-2048 & ECDSA P-256 keys)");
            sendHelloForRoom(currentRoom);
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
                    currentRoomMembers.clear();
                    currentRoomMembers.addAll(users);
                    membersModel.clear();
                    for (String user : users) {
                        membersModel.addElement(user);
                    }
                    updateE2eeBanner();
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
            inspectorDialog.recordFrame("IN ", envelope, rawPayload.length);
            if (!currentRoom.equals(envelope.getRoomId())) {
                return;
            }
            E2eeSession.IncomingResult result = session.processIncoming(envelope);
            if (result instanceof E2eeSession.PeerPinned pinned) {
                currentRoomMembers.add(pinned.userId());
                updateE2eeBanner();
                appendSystem("Pinned E2EE public keys for '" + pinned.userId() + "'");
                if (pinned.shouldReplyHello()) {
                    sendHelloForRoom(pinned.roomId());
                }
            } else if (result instanceof E2eeSession.PeerAlreadyPinned existing) {
                currentRoomMembers.add(existing.userId());
                updateE2eeBanner();
                if (existing.shouldReplyHello()) {
                    sendHelloForRoom(existing.roomId());
                }
            } else if (result instanceof E2eeSession.KeyChanged changed) {
                appendSystem("SECURITY WARNING: '" + changed.event().userId()
                        + "' announced different public keys! Pinned keys were NOT replaced.");
            } else if (result instanceof E2eeSession.TextMessage msg) {
                appendChat(msg.ts(), msg.from(), msg.text());
            } else if (result instanceof E2eeSession.Dropped dropped) {
                appendSystem("Dropped " + envelope.getType() + " from '" + dropped.from()
                        + "' (" + dropped.reason() + ")");
            }
        });
    }

    @Override
    public void onEnvelopeSent(Envelope envelope, byte[] rawPayload) {
        SwingUtilities.invokeLater(() -> inspectorDialog.recordFrame("OUT", envelope, rawPayload.length));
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
