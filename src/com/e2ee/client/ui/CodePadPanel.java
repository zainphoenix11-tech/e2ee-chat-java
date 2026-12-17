package com.e2ee.client.ui;

import com.e2ee.client.CodePadCodec;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.BiConsumer;

/**
 * Per-conversation encrypted live code pad using a {@link JTextArea} and last-writer-wins
 * synchronization with a monotonic revision counter (Spec 4.2).
 */
public final class CodePadPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private static final class RoomPad {
        CodePadCodec.CodePadState state = CodePadCodec.initialState();
        long lastSeenRemoteRev = 0L;
        String lastEditor = "";
    }

    private final String localUsername;
    private final BiConsumer<String, CodePadCodec.CodePadState> sendStateCallback;
    private final Map<String, RoomPad> padsByRoom = new LinkedHashMap<>();

    private final JComboBox<String> languageCombo =
            new JComboBox<>(CodePadCodec.ALLOWED_LANGUAGES.toArray(String[]::new));
    private final JLabel revLabel = new JLabel("rev #0");
    private final JLabel lwwNoteLabel = new JLabel(
            "LWW sync (version counter; simultaneous edits may overwrite)");
    private final JButton copyButton = new JButton("Copy All");
    private final JTextArea editorArea = new JTextArea();
    private final Timer debounceTimer;

    private String currentRoomId = "";
    private boolean interactive = false;
    private boolean suppressEvents = false;

    public CodePadPanel(
            String localUsername,
            BiConsumer<String, CodePadCodec.CodePadState> sendStateCallback) {
        this.localUsername = localUsername == null ? "" : localUsername;
        this.sendStateCallback = sendStateCallback;
        setLayout(new BorderLayout(0, 6));
        setBackground(DarkTheme.BG_PANEL);
        setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));

        add(buildToolbar(), BorderLayout.NORTH);
        add(buildEditor(), BorderLayout.CENTER);

        debounceTimer = new Timer(CodePadCodec.DEBOUNCE_MS, e -> flushLocalEdit());
        debounceTimer.setRepeats(false);
    }

    private JPanel buildToolbar() {
        JPanel toolbar = new JPanel(new BorderLayout(8, 4));
        toolbar.setBackground(DarkTheme.BG_SURFACE);
        toolbar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(5, 8, 5, 8)));

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        left.setBackground(DarkTheme.BG_SURFACE);

        JLabel langLabel = new JLabel("Language:");
        langLabel.setForeground(DarkTheme.TEXT_MUTED);
        langLabel.setFont(DarkTheme.UI_FONT);
        left.add(langLabel);

        languageCombo.setBackground(DarkTheme.BG_PANEL);
        languageCombo.setForeground(DarkTheme.TEXT_PRIMARY);
        languageCombo.setFont(DarkTheme.UI_FONT);
        languageCombo.setFocusable(false);
        languageCombo.addActionListener(e -> {
            if (!suppressEvents && interactive && !currentRoomId.isEmpty()) {
                commitAndSendImmediate();
            }
        });
        left.add(languageCombo);

        revLabel.setForeground(DarkTheme.ACCENT);
        revLabel.setFont(DarkTheme.UI_FONT_BOLD);
        left.add(revLabel);

        lwwNoteLabel.setForeground(DarkTheme.TEXT_MUTED);
        lwwNoteLabel.setFont(DarkTheme.UI_FONT.deriveFont(11f));
        left.add(lwwNoteLabel);

        toolbar.add(left, BorderLayout.WEST);

        DarkTheme.styleButton(copyButton, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 10, 3, 10));
        copyButton.addActionListener(e -> {
            Toolkit.getDefaultToolkit()
                    .getSystemClipboard()
                    .setContents(new StringSelection(editorArea.getText()), null);
            copyButton.setText("Copied");
            Timer reset = new Timer(1400, evt -> copyButton.setText("Copy All"));
            reset.setRepeats(false);
            reset.start();
        });
        toolbar.add(copyButton, BorderLayout.EAST);
        return toolbar;
    }

    private JScrollPane buildEditor() {
        editorArea.setBackground(DarkTheme.BG_PRIMARY);
        editorArea.setForeground(DarkTheme.TEXT_PRIMARY);
        editorArea.setCaretColor(DarkTheme.TEXT_PRIMARY);
        editorArea.setFont(DarkTheme.MONO_FONT);
        editorArea.setTabSize(4);
        editorArea.setLineWrap(false);
        editorArea.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
        editorArea.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                onEditorChanged();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                onEditorChanged();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                onEditorChanged();
            }
        });
        JScrollPane scroll = new JScrollPane(editorArea);
        scroll.setBorder(BorderFactory.createLineBorder(DarkTheme.BORDER, 1));
        return scroll;
    }

    public void setRoomAndInteractive(String roomId, boolean interactive) {
        String target = roomId == null ? "" : roomId;
        if (!target.equals(this.currentRoomId)) {
            if (debounceTimer.isRunning()) {
                debounceTimer.stop();
                flushLocalEdit();
            }
            this.currentRoomId = target;
            loadRoomIntoEditor(target);
        }
        this.interactive = interactive;
        editorArea.setEditable(interactive);
        languageCombo.setEnabled(interactive);
        updateRevLabel();
    }

    public void receiveState(String roomId, String fromPeer, CodePadCodec.CodePadState remote) {
        if (roomId == null || roomId.isEmpty() || remote == null) {
            return;
        }
        RoomPad pad = padsByRoom.computeIfAbsent(roomId, k -> new RoomPad());
        pad.lastSeenRemoteRev = Math.max(pad.lastSeenRemoteRev, remote.rev());
        CodePadCodec.ResolveResult resolved =
                CodePadCodec.resolve(pad.state, remote, fromPeer, localUsername);
        if (!resolved.accepted()) {
            return;
        }
        pad.state = resolved.state();
        pad.lastEditor = fromPeer == null ? "" : fromPeer;
        if (roomId.equals(currentRoomId)) {
            debounceTimer.stop();
            loadRoomIntoEditor(roomId);
        }
    }

    public void removeRoom(String roomId) {
        if (roomId == null) {
            return;
        }
        if (roomId.equals(currentRoomId)) {
            debounceTimer.stop();
        }
        padsByRoom.remove(roomId);
        if (roomId.equals(currentRoomId)) {
            loadRoomIntoEditor(roomId);
        }
    }

    public void disposeResources() {
        debounceTimer.stop();
        padsByRoom.clear();
    }

    private void onEditorChanged() {
        if (suppressEvents || !interactive || currentRoomId.isEmpty()) {
            return;
        }
        debounceTimer.restart();
    }

    private void flushLocalEdit() {
        if (!interactive || currentRoomId.isEmpty()) {
            return;
        }
        commitAndSendImmediate();
    }

    private void commitAndSendImmediate() {
        if (currentRoomId.isEmpty()) {
            return;
        }
        String text = editorArea.getText();
        if (text.length() > CodePadCodec.MAX_CONTENT_LENGTH) {
            text = text.substring(0, CodePadCodec.MAX_CONTENT_LENGTH);
            suppressEvents = true;
            try {
                editorArea.setText(text);
            } finally {
                suppressEvents = false;
            }
        }
        String lang = (String) languageCombo.getSelectedItem();
        RoomPad pad = padsByRoom.computeIfAbsent(currentRoomId, k -> new RoomPad());
        CodePadCodec.CodePadState next = CodePadCodec.applyLocalEdit(
                pad.state, pad.lastSeenRemoteRev, text, lang);
        pad.state = next;
        pad.lastEditor = localUsername;
        updateRevLabel();
        if (sendStateCallback != null) {
            sendStateCallback.accept(currentRoomId, next);
        }
    }

    private void loadRoomIntoEditor(String roomId) {
        RoomPad pad = roomId.isEmpty()
                ? new RoomPad()
                : padsByRoom.computeIfAbsent(roomId, k -> new RoomPad());
        suppressEvents = true;
        try {
            editorArea.setText(pad.state.content());
            editorArea.setCaretPosition(Math.min(editorArea.getCaretPosition(), editorArea.getDocument().getLength()));
            languageCombo.setSelectedItem(pad.state.language());
        } finally {
            suppressEvents = false;
        }
        updateRevLabel();
    }

    private void updateRevLabel() {
        if (currentRoomId.isEmpty()) {
            revLabel.setText("rev #0");
            return;
        }
        RoomPad pad = padsByRoom.get(currentRoomId);
        long rev = pad == null ? 0L : pad.state.rev();
        String editor = (pad != null && !pad.lastEditor.isEmpty()) ? " (" + pad.lastEditor + ")" : "";
        revLabel.setText("rev #" + rev + editor);
    }
}
