package com.e2ee.client.ui;

import com.e2ee.common.Envelope;
import com.e2ee.common.PaddingHelper;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.JTableHeader;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * Developer diagnostics panel displaying live envelope frame sizes, padding byte counts,
 * real-vs-dummy counts, and inter-frame timing for Traffic Padding (Spec 3.5).
 */
public final class TrafficMonitorPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    public static final int MAX_ROWS = 100;

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    private static final String[] COLUMNS = {
        "Time", "Dir", "Type", "Payload (B)", "Wire (B)", "Pad (B)", "Delta (ms)", "Room"
    };

    public record FrameSample(
            long recordedAtMs,
            String direction,
            String type,
            int payloadBytes,
            int wireBytes,
            int padBytes,
            long deltaMs,
            String roomId) {
    }

    private final List<FrameSample> samples = new ArrayList<>();
    private final DefaultTableModel tableModel = new DefaultTableModel(COLUMNS, 0) {
        private static final long serialVersionUID = 1L;

        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final JTable table = new JTable(tableModel);
    private final ModernUi.PillBadge modeBadge =
            new ModernUi.PillBadge("", ModernUi.PillBadge.Tone.SUCCESS, true);
    private final JLabel dummyStatusLabel = new JLabel();
    private final JLabel countsLabel = new JLabel();
    private final JLabel sizesLabel = new JLabel();
    private final JLabel timingLabel = new JLabel();

    private final JButton settingsButton = new JButton("Traffic Settings...");
    private final JButton clearButton = new JButton("Clear");
    private final JButton closeButton = new JButton("Close");
    private JScrollPane tableScroll;

    private int totalFrames;
    private int realFrames;
    private int dummyFrames;
    private int minPayloadBytes = Integer.MAX_VALUE;
    private int maxPayloadBytes;
    private int lastPayloadBytes;
    private long lastTimestampMs = -1L;
    private long lastDeltaMs = -1L;
    private long totalDeltaMs;
    private int deltaCount;
    private boolean lastDummyEnabled = true;
    private Runnable themeUnsub;

    public TrafficMonitorPanel() {
        this(null, null);
    }

    public TrafficMonitorPanel(Runnable onOpenSettings, Runnable onClose) {
        setLayout(new BorderLayout(8, 10));
        setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));
        buildUi(onOpenSettings, onClose);
        applyTheme(ThemeManager.current());
        updatePaddingStatus(true, true, 3_000L);
        refreshSummary();
    }

    @Override
    public void addNotify() {
        super.addNotify();
        if (themeUnsub == null) {
            themeUnsub = ThemeManager.onThemeChanged(this::applyTheme);
        }
    }

    @Override
    public void removeNotify() {
        if (themeUnsub != null) {
            themeUnsub.run();
            themeUnsub = null;
        }
        super.removeNotify();
    }

    public JDialog createDialog(JFrame owner) {
        JDialog dialog = new JDialog(owner, "Traffic Padding Monitor (Dev Panel)", false);
        dialog.setMinimumSize(new Dimension(840, 480));
        dialog.setContentPane(this);
        dialog.pack();
        dialog.setLocationRelativeTo(owner);
        return dialog;
    }

    private void buildUi(Runnable onOpenSettings, Runnable onClose) {
        JPanel topPanel = new JPanel(new BorderLayout(0, 6));
        topPanel.setOpaque(false);

        ModernUi.ModernCardPanel statusBar = new ModernUi.ModernCardPanel(12, true);
        statusBar.setLayout(new FlowLayout(FlowLayout.LEFT, 10, 7));
        dummyStatusLabel.setFont(DarkTheme.UI_FONT);
        statusBar.add(modeBadge);
        statusBar.add(dummyStatusLabel);
        topPanel.add(statusBar, BorderLayout.NORTH);

        ModernUi.ModernCardPanel statsBar = new ModernUi.ModernCardPanel(12, true);
        statsBar.setLayout(new FlowLayout(FlowLayout.LEFT, 16, 7));
        countsLabel.setFont(DarkTheme.MONO_FONT);
        sizesLabel.setFont(DarkTheme.MONO_FONT);
        timingLabel.setFont(DarkTheme.MONO_FONT);
        statsBar.add(countsLabel);
        statsBar.add(sizesLabel);
        statsBar.add(timingLabel);
        topPanel.add(statsBar, BorderLayout.SOUTH);

        add(topPanel, BorderLayout.NORTH);

        table.setFont(DarkTheme.MONO_FONT);
        table.setRowHeight(24);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setFillsViewportHeight(true);

        JTableHeader header = table.getTableHeader();
        header.setFont(DarkTheme.UI_FONT_BOLD);
        header.setReorderingAllowed(false);

        table.setDefaultRenderer(Object.class, new MonitorCellRenderer());

        int[] widths = { 96, 48, 86, 84, 76, 72, 84, 180 };
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }

        tableScroll = new JScrollPane(table);
        ModernUi.styleScrollPane(tableScroll, true);
        add(tableScroll, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setOpaque(false);
        if (onOpenSettings != null) {
            ModernUi.styleButton(settingsButton, DarkTheme.ButtonStyle.SECONDARY);
            settingsButton.addActionListener(e -> onOpenSettings.run());
            footer.add(settingsButton);
        }
        ModernUi.styleButton(clearButton, DarkTheme.ButtonStyle.SECONDARY);
        clearButton.addActionListener(e -> clear());
        footer.add(clearButton);

        if (onClose != null) {
            ModernUi.styleButton(closeButton, DarkTheme.ButtonStyle.SECONDARY);
            closeButton.addActionListener(e -> onClose.run());
            footer.add(closeButton);
        }
        add(footer, BorderLayout.SOUTH);
    }

    private void applyTheme(ThemePalette p) {
        setBackground(p.canvasBg);
        dummyStatusLabel.setForeground(lastDummyEnabled ? p.textPrimary : p.textMuted);
        countsLabel.setForeground(p.textPrimary);
        sizesLabel.setForeground(p.accentHighlight);
        timingLabel.setForeground(p.textMuted);

        table.setBackground(p.canvasBg);
        table.setForeground(p.textPrimary);
        table.setGridColor(p.border);
        table.setSelectionBackground(p.primaryStart);
        table.setSelectionForeground(p.btnPrimaryFg);

        JTableHeader header = table.getTableHeader();
        header.setBackground(p.surfaceBg);
        header.setForeground(p.textPrimary);

        if (tableScroll != null) {
            ModernUi.styleScrollPane(tableScroll, true);
            tableScroll.getViewport().setBackground(p.canvasBg);
        }
        table.repaint();
        repaint();
    }

    public void updatePaddingStatus(boolean paddingEnabled, boolean dummyEnabled, long intervalMs) {
        this.lastDummyEnabled = dummyEnabled;
        ThemePalette p = ThemeManager.current();
        if (paddingEnabled) {
            modeBadge.setText("PADDING ON: Fixed " + PaddingHelper.FIXED_ENVELOPE_BYTES + " B");
            modeBadge.setTone(ModernUi.PillBadge.Tone.SUCCESS);
        } else {
            modeBadge.setText("PADDING OFF: Variable Size");
            modeBadge.setTone(ModernUi.PillBadge.Tone.WARNING);
        }

        if (dummyEnabled) {
            String secText = String.format(java.util.Locale.ROOT, "%.1fs", intervalMs / 1000.0);
            dummyStatusLabel.setText("Dummy cover traffic: ON (every " + secText + " when idle)");
            dummyStatusLabel.setForeground(p.textPrimary);
        } else {
            dummyStatusLabel.setText("Dummy cover traffic: OFF");
            dummyStatusLabel.setForeground(p.textMuted);
        }
    }

    public void recordFrame(String direction, Envelope envelope, int rawPayloadBytes) {
        recordFrame(direction, envelope, rawPayloadBytes, System.currentTimeMillis());
    }

    public void recordFrame(String direction, Envelope envelope, int rawPayloadBytes, long nowMs) {
        if (envelope == null) {
            return;
        }
        long deltaMs = lastTimestampMs < 0L ? 0L : Math.max(0L, nowMs - lastTimestampMs);
        if (lastTimestampMs >= 0L) {
            lastDeltaMs = deltaMs;
            totalDeltaMs += deltaMs;
            deltaCount++;
        }
        lastTimestampMs = nowMs;

        int wireBytes = rawPayloadBytes + 4;
        int padBytes = envelope.getPad().length;
        String type = envelope.getType();

        totalFrames++;
        if ("dummy".equals(type)) {
            dummyFrames++;
        } else {
            realFrames++;
        }
        lastPayloadBytes = rawPayloadBytes;
        if (rawPayloadBytes < minPayloadBytes) {
            minPayloadBytes = rawPayloadBytes;
        }
        if (rawPayloadBytes > maxPayloadBytes) {
            maxPayloadBytes = rawPayloadBytes;
        }

        FrameSample sample = new FrameSample(
                nowMs,
                direction == null ? "" : direction.trim(),
                type,
                rawPayloadBytes,
                wireBytes,
                padBytes,
                deltaMs,
                envelope.getRoomId());

        if (samples.size() >= MAX_ROWS) {
            samples.remove(0);
            tableModel.removeRow(0);
        }
        samples.add(sample);
        tableModel.addRow(new Object[] {
            TIME_FMT.format(Instant.ofEpochMilli(sample.recordedAtMs())),
            sample.direction(),
            sample.type(),
            sample.payloadBytes(),
            sample.wireBytes(),
            sample.padBytes(),
            deltaCount == 0 && totalFrames == 1 ? "-" : sample.deltaMs(),
            sample.roomId()
        });

        int lastRow = tableModel.getRowCount() - 1;
        if (lastRow >= 0) {
            table.scrollRectToVisible(table.getCellRect(lastRow, 0, true));
        }
        refreshSummary();
    }

    public void clear() {
        samples.clear();
        tableModel.setRowCount(0);
        totalFrames = 0;
        realFrames = 0;
        dummyFrames = 0;
        minPayloadBytes = Integer.MAX_VALUE;
        maxPayloadBytes = 0;
        lastPayloadBytes = 0;
        lastTimestampMs = -1L;
        lastDeltaMs = -1L;
        totalDeltaMs = 0L;
        deltaCount = 0;
        refreshSummary();
    }

    public List<FrameSample> getSamples() {
        return List.copyOf(samples);
    }

    public int getTotalFrames() {
        return totalFrames;
    }

    public int getDummyFrames() {
        return dummyFrames;
    }

    public int getMinPayloadBytes() {
        return totalFrames == 0 ? 0 : minPayloadBytes;
    }

    public int getMaxPayloadBytes() {
        return maxPayloadBytes;
    }

    private void refreshSummary() {
        countsLabel.setText(
                "Frames: " + totalFrames + " (" + realFrames + " real, " + dummyFrames + " dummy)");
        if (totalFrames == 0) {
            sizesLabel.setText("Payload: -");
            timingLabel.setText("Timing: -");
        } else {
            sizesLabel.setText(
                    "Payload: last=" + lastPayloadBytes + " B, min=" + minPayloadBytes
                            + " B, max=" + maxPayloadBytes + " B");
            if (deltaCount == 0) {
                timingLabel.setText("Timing: waiting for 2nd frame");
            } else {
                long avgDelta = totalDeltaMs / deltaCount;
                timingLabel.setText("Timing: last=" + lastDeltaMs + " ms, avg=" + avgDelta + " ms");
            }
        }
    }

    private static final class MonitorCellRenderer extends DefaultTableCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public Component getTableCellRendererComponent(
                JTable tbl, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
            Component comp = super.getTableCellRendererComponent(
                    tbl, value, isSelected, hasFocus, row, column);
            ThemePalette p = ThemeManager.current();
            if (!isSelected) {
                Object typeObj = tbl.getModel().getValueAt(row, 2);
                boolean isDummy = "dummy".equals(typeObj);
                comp.setBackground(row % 2 == 0 ? p.canvasBg : p.surfaceBg);
                if (isDummy) {
                    comp.setForeground(p.textMuted);
                } else if (column == 3 && Integer.valueOf(PaddingHelper.FIXED_ENVELOPE_BYTES).equals(value)) {
                    comp.setForeground(p.verifiedFg);
                } else {
                    comp.setForeground(p.textPrimary);
                }
            }
            return comp;
        }
    }
}
