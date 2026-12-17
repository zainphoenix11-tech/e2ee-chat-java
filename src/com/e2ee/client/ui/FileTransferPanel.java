package com.e2ee.client.ui;

import com.e2ee.common.FileTransferProtocol;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Insets;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * In-memory encrypted file transfer list per room displaying {@link JProgressBar} progress for
 * outgoing/incoming chunks and a {@link JFileChooser} save action for verified received files
 * (Spec 3.2).
 */
public final class FileTransferPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private static final class TransferEntry {
        final String key;
        final String roomId;
        final String peer;
        final boolean outgoing;
        final String fileName;
        final int totalChunks;
        int completedChunks;
        long bytesTransferred;
        String statusText;
        boolean finished;
        boolean failed;
        byte[] verifiedBytes;

        TransferEntry(
                String key,
                String roomId,
                String peer,
                boolean outgoing,
                String fileName,
                int totalChunks) {
            this.key = key;
            this.roomId = roomId;
            this.peer = peer;
            this.outgoing = outgoing;
            this.fileName = fileName;
            this.totalChunks = Math.max(1, totalChunks);
            this.statusText = outgoing ? "Encrypting & sending..." : "Receiving...";
        }
    }

    private final Map<String, TransferEntry> entriesByKey = new LinkedHashMap<>();
    private final JPanel listPanel = new JPanel();
    private final JLabel headerLabel = new JLabel("Encrypted File Transfers");
    private final JButton clearDoneButton = new JButton("Clear Finished");
    private String currentRoomId = "";

    public FileTransferPanel() {
        setLayout(new BorderLayout(0, 4));
        setBackground(DarkTheme.BG_SURFACE);
        setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(6, 8, 6, 8)));

        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.setBackground(DarkTheme.BG_SURFACE);
        headerLabel.setFont(DarkTheme.UI_FONT_BOLD);
        headerLabel.setForeground(DarkTheme.TEXT_PRIMARY);
        top.add(headerLabel, BorderLayout.WEST);

        DarkTheme.styleButton(
                clearDoneButton, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 8, 2, 8));
        clearDoneButton.addActionListener(e -> clearFinishedForCurrentRoom());
        top.add(clearDoneButton, BorderLayout.EAST);
        add(top, BorderLayout.NORTH);

        listPanel.setLayout(new BoxLayout(listPanel, BoxLayout.Y_AXIS));
        listPanel.setBackground(DarkTheme.BG_PRIMARY);
        JScrollPane scroll = new JScrollPane(listPanel);
        scroll.setPreferredSize(new Dimension(0, 128));
        scroll.getVerticalScrollBar().setUnitIncrement(12);
        add(scroll, BorderLayout.CENTER);

        setVisible(false);
    }

    public void setCurrentRoom(String roomId) {
        this.currentRoomId = roomId == null ? "" : roomId;
        rebuildForCurrentRoom();
    }

    public void startOutgoing(
            String key, String roomId, String peer, String fileName, int totalChunks, long totalBytes) {
        TransferEntry entry = new TransferEntry(key, roomId, peer, true, fileName, totalChunks);
        entry.statusText = "Sending 0 / " + totalChunks + " ("
                + FileTransferProtocol.formatSize(totalBytes) + ")";
        entriesByKey.put(key, entry);
        if (currentRoomId.equals(roomId)) {
            rebuildForCurrentRoom();
        }
    }

    public void updateOutgoingProgress(String key, int sentChunks, long sentBytes) {
        TransferEntry entry = entriesByKey.get(key);
        if (entry == null) {
            return;
        }
        entry.completedChunks = sentChunks;
        entry.bytesTransferred = sentBytes;
        entry.statusText = "Sending " + sentChunks + " / " + entry.totalChunks
                + " (" + FileTransferProtocol.formatSize(sentBytes) + ")";
        if (currentRoomId.equals(entry.roomId)) {
            rebuildForCurrentRoom();
        }
    }

    public void completeOutgoing(String key, long totalBytes) {
        TransferEntry entry = entriesByKey.get(key);
        if (entry == null) {
            return;
        }
        entry.completedChunks = entry.totalChunks;
        entry.bytesTransferred = totalBytes;
        entry.finished = true;
        entry.failed = false;
        entry.statusText = "Sent (" + FileTransferProtocol.formatSize(totalBytes) + ")";
        if (currentRoomId.equals(entry.roomId)) {
            rebuildForCurrentRoom();
        }
    }

    public void failTransfer(String key, String roomId, String peer, String fileName, String message) {
        TransferEntry entry = entriesByKey.get(key);
        if (entry == null) {
            entry = new TransferEntry(key, roomId, peer, false, fileName, 1);
            entriesByKey.put(key, entry);
        }
        entry.finished = true;
        entry.failed = true;
        entry.verifiedBytes = null;
        entry.statusText = message;
        if (currentRoomId.equals(entry.roomId)) {
            rebuildForCurrentRoom();
        }
    }

    public void updateIncomingProgress(
            String key,
            String roomId,
            String peer,
            String fileName,
            int receivedChunks,
            int totalChunks,
            long receivedBytes) {
        TransferEntry entry = entriesByKey.get(key);
        if (entry == null) {
            entry = new TransferEntry(key, roomId, peer, false, fileName, totalChunks);
            entriesByKey.put(key, entry);
        }
        entry.completedChunks = receivedChunks;
        entry.bytesTransferred = receivedBytes;
        entry.statusText = "Receiving " + receivedChunks + " / " + entry.totalChunks
                + " (" + FileTransferProtocol.formatSize(receivedBytes) + ")";
        if (currentRoomId.equals(roomId)) {
            rebuildForCurrentRoom();
        }
    }

    public void completeIncoming(
            String key,
            String roomId,
            String peer,
            String fileName,
            int totalChunks,
            byte[] verifiedBytes) {
        TransferEntry entry = entriesByKey.get(key);
        if (entry == null) {
            entry = new TransferEntry(key, roomId, peer, false, fileName, totalChunks);
            entriesByKey.put(key, entry);
        }
        entry.completedChunks = entry.totalChunks;
        entry.bytesTransferred = verifiedBytes.length;
        entry.finished = true;
        entry.failed = false;
        entry.verifiedBytes = verifiedBytes;
        entry.statusText = "Verified SHA-256 (" + FileTransferProtocol.formatSize(verifiedBytes.length) + ")";
        if (currentRoomId.equals(roomId)) {
            rebuildForCurrentRoom();
        }
    }

    public void removeRoom(String roomId) {
        if (roomId == null) {
            return;
        }
        entriesByKey.values().removeIf(e -> roomId.equals(e.roomId));
        if (roomId.equals(currentRoomId)) {
            rebuildForCurrentRoom();
        }
    }

    public void clearAll() {
        entriesByKey.clear();
        rebuildForCurrentRoom();
    }

    private void clearFinishedForCurrentRoom() {
        entriesByKey.values().removeIf(e -> currentRoomId.equals(e.roomId) && e.finished);
        rebuildForCurrentRoom();
    }

    private void rebuildForCurrentRoom() {
        listPanel.removeAll();
        List<TransferEntry> roomEntries = new ArrayList<>();
        for (TransferEntry entry : entriesByKey.values()) {
            if (currentRoomId.equals(entry.roomId)) {
                roomEntries.add(entry);
            }
        }
        if (roomEntries.isEmpty()) {
            setVisible(false);
            revalidate();
            repaint();
            return;
        }
        headerLabel.setText("Encrypted File Transfers (" + roomEntries.size() + ")");
        for (TransferEntry entry : roomEntries) {
            listPanel.add(buildEntryRow(entry));
            listPanel.add(Box.createVerticalStrut(4));
        }
        setVisible(true);
        revalidate();
        repaint();
    }

    private JPanel buildEntryRow(TransferEntry entry) {
        JPanel row = new JPanel(new BorderLayout(8, 2));
        row.setBackground(DarkTheme.BG_SURFACE);
        row.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(
                        entry.failed ? DarkTheme.DANGER : DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(5, 8, 5, 8)));
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 58));
        row.setAlignmentX(Component.LEFT_ALIGNMENT);

        String dirLabel = entry.outgoing ? "To " + entry.peer : "From " + entry.peer;
        JLabel title = new JLabel(entry.fileName + "   [" + dirLabel + "]");
        title.setFont(DarkTheme.UI_FONT_BOLD);
        title.setForeground(entry.failed ? DarkTheme.DANGER_FG : DarkTheme.TEXT_PRIMARY);
        row.add(title, BorderLayout.NORTH);

        JProgressBar progressBar = new JProgressBar(0, entry.totalChunks);
        progressBar.setValue(Math.min(entry.completedChunks, entry.totalChunks));
        progressBar.setString(entry.statusText);
        DarkTheme.styleProgressBar(progressBar);
        if (entry.failed) {
            progressBar.setForeground(DarkTheme.DANGER);
        } else if (entry.finished) {
            progressBar.setForeground(new java.awt.Color(0x22, 0xC5, 0x5E));
        }
        row.add(progressBar, BorderLayout.CENTER);

        if (!entry.outgoing && entry.finished && !entry.failed && entry.verifiedBytes != null) {
            JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
            right.setBackground(DarkTheme.BG_SURFACE);
            JButton saveBtn = new JButton("Save...");
            DarkTheme.styleButton(saveBtn, DarkTheme.ButtonStyle.PRIMARY, new Insets(3, 10, 3, 10));
            saveBtn.addActionListener(e -> saveVerifiedFile(entry));
            right.add(saveBtn);
            row.add(right, BorderLayout.EAST);
        }
        return row;
    }

    private void saveVerifiedFile(TransferEntry entry) {
        if (entry.verifiedBytes == null) {
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save Verified File");
        chooser.setSelectedFile(new File(entry.fileName));
        int choice = chooser.showSaveDialog(this);
        if (choice != JFileChooser.APPROVE_OPTION || chooser.getSelectedFile() == null) {
            return;
        }
        File target = chooser.getSelectedFile();
        if (target.exists()) {
            int overwrite = JOptionPane.showConfirmDialog(
                    this,
                    "Overwrite existing file '" + target.getName() + "'?",
                    "Confirm Overwrite",
                    JOptionPane.YES_NO_OPTION,
                    JOptionPane.WARNING_MESSAGE);
            if (overwrite != JOptionPane.YES_OPTION) {
                return;
            }
        }
        try {
            Files.write(target.toPath(), entry.verifiedBytes);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Failed to save file: " + ex.getMessage(),
                    "Save Error",
                    JOptionPane.ERROR_MESSAGE);
        }
    }
}
