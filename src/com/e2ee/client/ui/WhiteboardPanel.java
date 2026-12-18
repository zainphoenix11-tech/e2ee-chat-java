package com.e2ee.client.ui;

import com.e2ee.client.WhiteboardCodec;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.Timer;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.BiConsumer;

/**
 * Per-conversation encrypted collaborative whiteboard panel (Spec 4.2).
 *
 * <p>Uses normalized {@code [0..1]} coordinates, preset stroke colors and widths, a Clear action,
 * ~30 Hz outgoing stroke batching ({@link WhiteboardCodec#BATCH_INTERVAL_MS}), and incoming
 * per-sender rate limiting. State lives strictly in memory per room.
 */
public final class WhiteboardPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private static final Integer[] WIDTH_OPTIONS = { 2, 4, 6, 10, 14 };

    private final BiConsumer<String, WhiteboardCodec.Payload> sendPayloadCallback;
    private final Map<String, List<WhiteboardCodec.Stroke>> strokesByRoom = new LinkedHashMap<>();
    private final WhiteboardCodec.PeerRateLimiter rateLimiter = new WhiteboardCodec.PeerRateLimiter();

    private final List<JButton> colorButtons = new ArrayList<>();
    private final JComboBox<Integer> widthCombo = new JComboBox<>(WIDTH_OPTIONS);
    private final JButton clearButton = new JButton("Clear");
    private final JLabel colorLabel = new JLabel("Color:");
    private final JLabel widthLabel = new JLabel("  Width:");
    private final JLabel statusLabel = new JLabel("0 strokes");
    private final CanvasPanel canvas = new CanvasPanel();
    private final Timer batchTimer;

    private String currentRoomId = "";
    private boolean interactive = false;
    private String selectedColorHex = WhiteboardCodec.PRESET_COLORS.get(0);
    private int selectedWidth = 4;
    private WhiteboardCodec.StrokeBatcher activeBatcher;
    private Runnable themeUnsub;

    public WhiteboardPanel(BiConsumer<String, WhiteboardCodec.Payload> sendPayloadCallback) {
        this.sendPayloadCallback = sendPayloadCallback;
        setLayout(new BorderLayout(0, 8));
        setOpaque(false);
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        add(buildToolbar(), BorderLayout.NORTH);
        add(canvas, BorderLayout.CENTER);
        applyTheme(ThemeManager.current());

        batchTimer = new Timer((int) WhiteboardCodec.BATCH_INTERVAL_MS, e -> onBatchTimerTick());
        batchTimer.setCoalesce(true);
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

    private void applyTheme(ThemePalette p) {
        colorLabel.setForeground(p.textMuted);
        widthLabel.setForeground(p.textMuted);
        statusLabel.setForeground(p.textMuted);
        ModernUi.styleComboBox(widthCombo);
        updateColorButtonSelection();
        repaint();
    }

    private JPanel buildToolbar() {
        ModernUi.ModernCardPanel toolbar = new ModernUi.ModernCardPanel(12, true);
        toolbar.setLayout(new BorderLayout(8, 4));
        toolbar.setBorder(BorderFactory.createEmptyBorder(7, 12, 7, 12));

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        left.setOpaque(false);

        colorLabel.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(12f));
        left.add(colorLabel);

        for (String hex : WhiteboardCodec.PRESET_COLORS) {
            JButton swatch = createColorButton(hex);
            colorButtons.add(swatch);
            left.add(swatch);
        }
        updateColorButtonSelection();

        widthLabel.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(12f));
        left.add(widthLabel);

        widthCombo.setSelectedItem(selectedWidth);
        ModernUi.styleComboBox(widthCombo);
        widthCombo.addActionListener(e -> {
            Object val = widthCombo.getSelectedItem();
            if (val instanceof Integer w) {
                selectedWidth = w;
            }
        });
        left.add(widthCombo);

        ModernUi.styleButton(clearButton, DarkTheme.ButtonStyle.DANGER, new Insets(4, 11, 4, 11), 8);
        clearButton.addActionListener(e -> onClearClicked());
        left.add(clearButton);

        toolbar.add(left, BorderLayout.WEST);

        statusLabel.setFont(DarkTheme.UI_FONT.deriveFont(12f));
        toolbar.add(statusLabel, BorderLayout.EAST);
        return toolbar;
    }

    private JButton createColorButton(String hex) {
        Color swatchColor = Color.decode(hex);
        JButton btn = new JButton(" ") {
            private static final long serialVersionUID = 1L;

            @Override
            protected void paintComponent(Graphics g) {
                ThemePalette p = ThemeManager.current();
                boolean active = hex.equalsIgnoreCase(selectedColorHex);
                int w = getWidth();
                int h = getHeight();
                Graphics2D g2 = (Graphics2D) g.create();
                try {
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    if (active) {
                        g2.setStroke(new BasicStroke(2f));
                        g2.setColor(p.textPrimary);
                        g2.draw(new Ellipse2D.Float(1.5f, 1.5f, w - 3f, h - 3f));
                    }
                    int pad = active ? 4 : 3;
                    g2.setColor(swatchColor);
                    g2.fill(new Ellipse2D.Float(pad, pad, w - pad * 2f, h - pad * 2f));
                    if (!active) {
                        g2.setStroke(new BasicStroke(1f));
                        g2.setColor(p.border);
                        g2.draw(new Ellipse2D.Float(pad, pad, w - pad * 2f, h - pad * 2f));
                    }
                } finally {
                    g2.dispose();
                }
            }
        };
        btn.putClientProperty("swatchHex", hex);
        btn.setPreferredSize(new Dimension(24, 24));
        btn.setMinimumSize(new Dimension(24, 24));
        btn.setMargin(new Insets(0, 0, 0, 0));
        btn.setOpaque(false);
        btn.setContentAreaFilled(false);
        btn.setBorderPainted(false);
        btn.setFocusPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setToolTipText("Stroke color " + hex);
        btn.addActionListener(e -> {
            selectedColorHex = hex;
            updateColorButtonSelection();
        });
        return btn;
    }

    private void updateColorButtonSelection() {
        for (JButton btn : colorButtons) {
            btn.repaint();
        }
    }

    public void setRoomAndInteractive(String roomId, boolean interactive) {
        String target = roomId == null ? "" : roomId;
        if (!target.equals(this.currentRoomId)) {
            cancelActiveStroke();
            this.currentRoomId = target;
        }
        this.interactive = interactive;
        clearButton.setEnabled(interactive);
        widthCombo.setEnabled(interactive);
        for (JButton btn : colorButtons) {
            btn.setEnabled(interactive);
        }
        canvas.setCursor(interactive
                ? Cursor.getPredefinedCursor(Cursor.CROSSHAIR_CURSOR)
                : Cursor.getDefaultCursor());
        updateStatusLabel();
        canvas.repaint();
    }

    /**
     * Applies an incoming decrypted &amp; validated whiteboard payload from {@code fromPeer} in
     * {@code roomId}, enforcing the per-sender rate limit.
     *
     * @return {@code true} if accepted, {@code false} if rate-limited
     */
    public boolean receivePayload(String roomId, String fromPeer, WhiteboardCodec.Payload payload) {
        if (roomId == null || roomId.isEmpty() || payload == null) {
            return false;
        }
        if (!rateLimiter.allow(fromPeer)) {
            return false;
        }
        List<WhiteboardCodec.Stroke> current = strokesByRoom.getOrDefault(roomId, List.of());
        List<WhiteboardCodec.Stroke> updated = WhiteboardCodec.applyPayload(current, payload);
        strokesByRoom.put(roomId, updated);
        if (roomId.equals(currentRoomId)) {
            updateStatusLabel();
            canvas.repaint();
        }
        return true;
    }

    public List<WhiteboardCodec.Stroke> getStrokes(String roomId) {
        return strokesByRoom.getOrDefault(roomId, List.of());
    }

    public void removeRoom(String roomId) {
        if (roomId == null) {
            return;
        }
        if (roomId.equals(currentRoomId)) {
            cancelActiveStroke();
        }
        strokesByRoom.remove(roomId);
        if (roomId.equals(currentRoomId)) {
            updateStatusLabel();
            canvas.repaint();
        }
    }

    public void disposeResources() {
        cancelActiveStroke();
        batchTimer.stop();
        strokesByRoom.clear();
        rateLimiter.reset(null);
    }

    private void onClearClicked() {
        if (!interactive || currentRoomId.isEmpty()) {
            return;
        }
        cancelActiveStroke();
        WhiteboardCodec.ClearPayload clear = new WhiteboardCodec.ClearPayload();
        strokesByRoom.put(currentRoomId, List.of());
        updateStatusLabel();
        canvas.repaint();
        if (sendPayloadCallback != null) {
            sendPayloadCallback.accept(currentRoomId, clear);
        }
    }

    private void onBatchTimerTick() {
        if (activeBatcher == null) {
            batchTimer.stop();
            return;
        }
        activeBatcher.flushIfDue();
        if (activeBatcher.isDone()) {
            activeBatcher = null;
            batchTimer.stop();
        }
    }

    private void cancelActiveStroke() {
        if (activeBatcher != null) {
            activeBatcher.cancel();
            activeBatcher = null;
        }
        batchTimer.stop();
    }

    private void updateStatusLabel() {
        List<WhiteboardCodec.Stroke> strokes = strokesByRoom.getOrDefault(currentRoomId, List.of());
        String mode = interactive ? "Encrypted live sync (~30 Hz)" : "Read-only";
        statusLabel.setText(strokes.size() + " stroke(s)  |  " + mode);
    }

    private final class CanvasPanel extends JPanel {
        private static final long serialVersionUID = 1L;

        CanvasPanel() {
            setOpaque(false);
            setPreferredSize(new Dimension(640, 360));

            MouseAdapter mouse = new MouseAdapter() {
                @Override
                public void mousePressed(MouseEvent e) {
                    if (!interactive || currentRoomId.isEmpty() || e.getButton() != MouseEvent.BUTTON1) {
                        return;
                    }
                    String strokeId = UUID.randomUUID().toString().substring(0, 16);
                    String targetRoom = currentRoomId;
                    activeBatcher = new WhiteboardCodec.StrokeBatcher(
                            strokeId,
                            selectedColorHex,
                            selectedWidth,
                            batch -> {
                                if (sendPayloadCallback != null) {
                                    sendPayloadCallback.accept(targetRoom, batch);
                                }
                            });
                    addPointAt(e.getX(), e.getY());
                    if (!batchTimer.isRunning()) {
                        batchTimer.start();
                    }
                }

                @Override
                public void mouseDragged(MouseEvent e) {
                    if (activeBatcher == null || !interactive) {
                        return;
                    }
                    addPointAt(e.getX(), e.getY());
                }

                @Override
                public void mouseReleased(MouseEvent e) {
                    if (activeBatcher != null) {
                        activeBatcher.finish();
                        onBatchTimerTick();
                    }
                }
            };
            addMouseListener(mouse);
            addMouseMotionListener(mouse);
        }

        private void addPointAt(int px, int py) {
            if (activeBatcher == null || currentRoomId.isEmpty()) {
                return;
            }
            WhiteboardCodec.Point pt =
                    WhiteboardCodec.normalizePoint(px, py, Math.max(1, getWidth()), Math.max(1, getHeight()));
            activeBatcher.addPoint(pt);
            WhiteboardCodec.StrokePayload localPatch = new WhiteboardCodec.StrokePayload(
                    activeBatcher.getId(), selectedColorHex, selectedWidth, List.of(pt));
            List<WhiteboardCodec.Stroke> current = strokesByRoom.getOrDefault(currentRoomId, List.of());
            strokesByRoom.put(currentRoomId, WhiteboardCodec.applyPayload(current, localPatch));
            updateStatusLabel();
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            ThemePalette p = ThemeManager.current();
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int w = Math.max(1, getWidth());
                int h = Math.max(1, getHeight());

                RoundRectangle2D.Float bg = new RoundRectangle2D.Float(0.5f, 0.5f, w - 1f, h - 1f, 14, 14);
                g2.setColor(p.lightMode ? p.surfaceBg : p.codeBg);
                g2.fill(bg);
                g2.setColor(p.border);
                g2.setStroke(new BasicStroke(1f));
                g2.draw(bg);

                List<WhiteboardCodec.Stroke> strokes =
                        strokesByRoom.getOrDefault(currentRoomId, List.of());
                for (WhiteboardCodec.Stroke stroke : strokes) {
                    List<WhiteboardCodec.Point> pts = stroke.points();
                    if (pts.isEmpty()) {
                        continue;
                    }
                    g2.setColor(Color.decode(stroke.colorHex()));
                    g2.setStroke(new BasicStroke(
                            stroke.width(), BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    if (pts.size() == 1) {
                        int x = (int) Math.round(pts.get(0).x() * w);
                        int y = (int) Math.round(pts.get(0).y() * h);
                        int r = Math.max(1, stroke.width() / 2);
                        g2.fillOval(x - r, y - r, r * 2, r * 2);
                    } else {
                        Path2D path = new Path2D.Double();
                        path.moveTo(pts.get(0).x() * w, pts.get(0).y() * h);
                        for (int i = 1; i < pts.size(); i++) {
                            path.lineTo(pts.get(i).x() * w, pts.get(i).y() * h);
                        }
                        g2.draw(path);
                    }
                }
            } finally {
                g2.dispose();
            }
        }
    }
}
