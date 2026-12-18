package com.e2ee.client.ui;

import com.e2ee.common.Envelope;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Deque;
import java.util.List;

/**
 * Modeless inspector window showing the last 20 raw wire envelope frames observed between this
 * client and the relay server ({@code ct} truncated, {@code wrappedKeys} user IDs, never plaintext).
 */
public final class ServerInspectorDialog extends JDialog {

    private static final long serialVersionUID = 1L;
    public static final int MAX_FRAMES = 20;
    private static final int CT_PREVIEW_CHARS = 36;
    private static final int SIG_PREVIEW_CHARS = 24;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    public record WireFrameEntry(
            long recordedAtMs,
            String direction,
            int wireBytes,
            String type,
            String roomId,
            String from,
            int ivBytes,
            int padBytes,
            String ctPreview,
            int ctBytes,
            List<String> wrappedUserIds,
            String sigPreview,
            int sigBytes) {
    }

    private final Deque<WireFrameEntry> entries = new ArrayDeque<>(MAX_FRAMES);
    private final JLabel countLabel = new JLabel("0 / " + MAX_FRAMES + " frames");
    private final JTextArea logArea = new JTextArea();

    public ServerInspectorDialog(JFrame owner) {
        super(owner, "What the Server Sees (Last " + MAX_FRAMES + " Raw Frames)", false);
        setMinimumSize(new Dimension(760, 420));
        buildUi();
        pack();
        setLocationRelativeTo(owner);
        refreshText();
    }

    private void buildUi() {
        JPanel root = new JPanel(new BorderLayout(8, 8));
        root.setBackground(DarkTheme.BG_PANEL);
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel header = new JPanel(new BorderLayout(8, 0));
        header.setBackground(DarkTheme.BG_SURFACE);
        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(6, 10, 6, 10)));

        JLabel desc = new JLabel(
                "Relay sees only routing metadata (type, room, from), wrapped user IDs, and opaque ciphertext.");
        desc.setForeground(DarkTheme.TEXT_PRIMARY);
        countLabel.setForeground(DarkTheme.ACCENT);
        countLabel.setFont(DarkTheme.UI_FONT_BOLD);

        header.add(desc, BorderLayout.WEST);
        header.add(countLabel, BorderLayout.EAST);
        root.add(header, BorderLayout.NORTH);

        logArea.setEditable(false);
        logArea.setLineWrap(true);
        logArea.setWrapStyleWord(false);
        logArea.setBackground(DarkTheme.BG_PRIMARY);
        logArea.setForeground(DarkTheme.TEXT_PRIMARY);
        logArea.setFont(DarkTheme.MONO_FONT);
        logArea.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        root.add(new JScrollPane(logArea), BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setBackground(DarkTheme.BG_PANEL);
        JButton clearBtn = new JButton("Clear");
        DarkTheme.styleButton(clearBtn, DarkTheme.ButtonStyle.SECONDARY);
        clearBtn.addActionListener(e -> clearEntries());
        JButton closeBtn = new JButton("Close");
        DarkTheme.styleButton(closeBtn, DarkTheme.ButtonStyle.SECONDARY);
        closeBtn.addActionListener(e -> setVisible(false));
        footer.add(clearBtn);
        footer.add(closeBtn);
        root.add(footer, BorderLayout.SOUTH);

        setContentPane(root);
    }

    /**
     * Records a raw envelope frame (call on Swing EDT).
     */
    public void recordFrame(String direction, Envelope envelope, int rawPayloadBytes) {
        if (envelope == null) {
            return;
        }
        byte[] ct = envelope.getCt();
        byte[] sig = envelope.getSig();
        String ctB64 = ct.length == 0 ? "(empty)" : truncate(Base64.getEncoder().encodeToString(ct), CT_PREVIEW_CHARS);
        String sigB64 = sig.length == 0 ? "(none)" : truncate(Base64.getEncoder().encodeToString(sig), SIG_PREVIEW_CHARS);
        List<String> wrappedIds = new ArrayList<>(envelope.getWrappedKeys().keySet());

        WireFrameEntry entry = new WireFrameEntry(
                System.currentTimeMillis(),
                direction,
                rawPayloadBytes + 4,
                envelope.getType(),
                envelope.getRoomId(),
                envelope.getFrom(),
                envelope.getIv().length,
                envelope.getPad().length,
                ctB64,
                ct.length,
                wrappedIds,
                sigB64,
                sig.length);

        while (entries.size() >= MAX_FRAMES) {
            entries.removeFirst();
        }
        entries.addLast(entry);
        refreshText();
    }

    public void clearEntries() {
        entries.clear();
        refreshText();
    }

    private void refreshText() {
        countLabel.setText(entries.size() + " / " + MAX_FRAMES + " frames");
        if (entries.isEmpty()) {
            logArea.setText("No encrypted or hello frames sent or received yet.\n");
            return;
        }
        StringBuilder sb = new StringBuilder();
        for (WireFrameEntry e : entries) {
            String time = TIME_FMT.format(Instant.ofEpochMilli(e.recordedAtMs()));
            sb.append('[').append(time).append("] ")
                    .append(e.direction()).append(" | ")
                    .append(e.wireBytes()).append(" B | ")
                    .append("type=").append(e.type()).append(" | ")
                    .append("room=").append(e.roomId()).append(" | ")
                    .append("from=").append(e.from()).append('\n')
                    .append("    iv=").append(e.ivBytes()).append(" B | ")
                    .append("pad=").append(e.padBytes()).append(" B | ")
                    .append("ct=").append(e.ctPreview()).append(" (").append(e.ctBytes()).append(" B) | ")
                    .append("wrappedKeys=[").append(String.join(", ", e.wrappedUserIds())).append("] | ")
                    .append("sig=").append(e.sigPreview()).append(" (").append(e.sigBytes()).append(" B)")
                    .append("\n\n");
        }
        logArea.setText(sb.toString());
        logArea.setCaretPosition(logArea.getDocument().getLength());
    }

    private static String truncate(String value, int maxLen) {
        if (value.length() <= maxLen) {
            return value;
        }
        return value.substring(0, maxLen) + "...";
    }
}
