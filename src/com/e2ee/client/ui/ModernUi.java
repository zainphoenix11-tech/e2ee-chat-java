package com.e2ee.client.ui;

import javax.swing.AbstractButton;
import javax.swing.BorderFactory;
import javax.swing.ButtonModel;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JCheckBoxMenuItem;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JProgressBar;
import javax.swing.JScrollBar;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.border.AbstractBorder;
import javax.swing.border.Border;
import javax.swing.plaf.basic.BasicButtonUI;
import javax.swing.plaf.basic.BasicComboBoxUI;
import javax.swing.plaf.basic.BasicComboPopup;
import javax.swing.plaf.basic.BasicMenuItemUI;
import javax.swing.plaf.basic.BasicProgressBarUI;
import javax.swing.plaf.basic.BasicScrollBarUI;
import javax.swing.plaf.basic.BasicSplitPaneDivider;
import javax.swing.plaf.basic.BasicSplitPaneUI;
import javax.swing.plaf.basic.BasicTabbedPaneUI;
import javax.swing.plaf.basic.ComboPopup;
import javax.swing.text.JTextComponent;
import java.awt.AlphaComposite;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.MultipleGradientPaint;
import java.awt.RadialGradientPaint;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.Window;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.HierarchyEvent;
import java.awt.event.HierarchyListener;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Path2D;
import java.awt.geom.Point2D;
import java.awt.geom.RoundRectangle2D;
import java.util.Collections;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.function.Consumer;

/**
 * Pure Java2D + lifecycle-safe {@link Timer} modern UI primitives supporting live theme switching
 * across all 4 {@link ThemePalette} presets.
 */
public final class ModernUi {

    public static final String PROP_BUTTON_STYLE = "e2ee.buttonStyle";
    public static final String PROP_BUTTON_PADDING = "e2ee.buttonPadding";
    public static final String PROP_BUTTON_RADIUS = "e2ee.buttonRadius";
    public static final String PROP_MENU_BUTTON = "e2ee.menuButton";
    private static final String PROP_FOCUS_WIRED = "e2ee.focusWired";
    private static final String PROP_COMBO_STYLED = "e2ee.comboStyled";

    public static final Insets DEFAULT_BUTTON_PADDING = new Insets(6, 14, 6, 14);
    public static final Insets COMPACT_BUTTON_PADDING = new Insets(4, 10, 4, 10);

    private ModernUi() {
    }

    public static Color blend(Color a, Color b, float t) {
        float clamped = Math.max(0f, Math.min(1f, t));
        int r = Math.round(a.getRed() + (b.getRed() - a.getRed()) * clamped);
        int g = Math.round(a.getGreen() + (b.getGreen() - a.getGreen()) * clamped);
        int bl = Math.round(a.getBlue() + (b.getBlue() - a.getBlue()) * clamped);
        int al = Math.round(a.getAlpha() + (b.getAlpha() - a.getAlpha()) * clamped);
        return new Color(
                Math.max(0, Math.min(255, r)),
                Math.max(0, Math.min(255, g)),
                Math.max(0, Math.min(255, bl)),
                Math.max(0, Math.min(255, al)));
    }

    public static Color withAlpha(Color c, int alpha) {
        return new Color(c.getRed(), c.getGreen(), c.getBlue(), Math.max(0, Math.min(255, alpha)));
    }

    public static float easeOutCubic(float t) {
        float inv = 1f - Math.max(0f, Math.min(1f, t));
        return 1f - inv * inv * inv;
    }

    public static void styleButton(JButton button, DarkTheme.ButtonStyle style) {
        styleButton(button, style, DEFAULT_BUTTON_PADDING, 10);
    }

    public static void styleButton(JButton button, DarkTheme.ButtonStyle style, Insets padding) {
        styleButton(button, style, padding, 10);
    }

    public static void styleButton(
            JButton button, DarkTheme.ButtonStyle style, Insets padding, int radius) {
        if (button == null || style == null) {
            return;
        }
        Insets resolvedPadding = padding != null ? padding : DEFAULT_BUTTON_PADDING;
        button.putClientProperty(PROP_BUTTON_STYLE, style);
        button.putClientProperty(PROP_BUTTON_PADDING, resolvedPadding);
        button.putClientProperty(PROP_BUTTON_RADIUS, radius);
        if (!(button.getUI() instanceof ModernButtonUI)) {
            button.setUI(new ModernButtonUI());
        }
        button.setOpaque(false);
        button.setContentAreaFilled(false);
        button.setBorderPainted(false);
        button.setFocusPainted(false);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setBorder(BorderFactory.createEmptyBorder(
                resolvedPadding.top, resolvedPadding.left, resolvedPadding.bottom, resolvedPadding.right));
        if (button.getFont() == null) {
            button.setFont(DarkTheme.UI_FONT_BOLD);
        }
        button.repaint();
    }

    public static void styleMenuButton(JButton button, Insets padding, int radius) {
        if (button == null) {
            return;
        }
        button.putClientProperty(PROP_MENU_BUTTON, Boolean.TRUE);
        styleButton(button, DarkTheme.ButtonStyle.SECONDARY, padding, radius);
    }

    public static void styleSplitPane(JSplitPane split) {
        if (split == null) {
            return;
        }
        split.setOpaque(false);
        split.setBorder(BorderFactory.createEmptyBorder());
        split.setDividerSize(8);
        split.setContinuousLayout(true);
        if (!(split.getUI() instanceof ModernSplitPaneUI)) {
            split.setUI(new ModernSplitPaneUI());
        }
        split.repaint();
    }

    public static void styleTextInput(JTextComponent field) {
        styleTextInput(field, new Insets(6, 10, 6, 10), 10);
    }

    public static void styleTextInput(JTextComponent field, Insets padding, int radius) {
        if (field == null) {
            return;
        }
        ThemePalette p = ThemeManager.current();
        field.setOpaque(true);
        field.setBackground(p.inputBg);
        field.setForeground(p.textPrimary);
        field.setCaretColor(p.textPrimary);
        field.setSelectionColor(p.primaryStart);
        field.setSelectedTextColor(p.selectionForeground());
        field.setBorder(new RoundedInputBorder(padding, radius, field));
        if (!Boolean.TRUE.equals(field.getClientProperty(PROP_FOCUS_WIRED))) {
            field.putClientProperty(PROP_FOCUS_WIRED, Boolean.TRUE);
            field.addFocusListener(new FocusAdapter() {
                @Override
                public void focusGained(FocusEvent e) {
                    field.repaint();
                }

                @Override
                public void focusLost(FocusEvent e) {
                    field.repaint();
                }
            });
        }
    }

    public static void styleTextArea(JTextArea area, boolean editable) {
        if (area == null) {
            return;
        }
        ThemePalette p = ThemeManager.current();
        area.setEditable(editable);
        area.setBackground(editable ? p.inputBg : p.surfaceBg);
        area.setForeground(p.textPrimary);
        area.setCaretColor(p.textPrimary);
        area.setSelectionColor(p.primaryStart);
        area.setSelectedTextColor(p.selectionForeground());
        area.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
    }

    public static void styleScrollPane(JScrollPane scrollPane, boolean withRoundedBorder) {
        if (scrollPane == null) {
            return;
        }
        ThemePalette p = ThemeManager.current();
        scrollPane.setOpaque(false);
        scrollPane.getViewport().setBackground(p.canvasBg);
        scrollPane.setBackground(p.surfaceBg);
        if (withRoundedBorder) {
            scrollPane.setBorder(new RoundedInputBorder(new Insets(1, 1, 1, 1), 10, null));
        } else {
            scrollPane.setBorder(BorderFactory.createEmptyBorder());
        }
        styleScrollBar(scrollPane.getVerticalScrollBar());
        styleScrollBar(scrollPane.getHorizontalScrollBar());
    }

    public static void styleScrollBar(JScrollBar bar) {
        if (bar == null) {
            return;
        }
        if (!(bar.getUI() instanceof ModernScrollBarUI)) {
            bar.setUI(new ModernScrollBarUI());
        }
        bar.setOpaque(false);
        bar.setUnitIncrement(14);
    }

    public static <T> void styleComboBox(JComboBox<T> combo) {
        if (combo == null) {
            return;
        }
        ThemePalette p = ThemeManager.current();
        combo.setFont(DarkTheme.UI_FONT);
        combo.setBackground(p.inputBg);
        combo.setForeground(p.textPrimary);
        combo.setFocusable(false);
        if (!(combo.getUI() instanceof ModernComboBoxUI)) {
            combo.setUI(new ModernComboBoxUI());
        }
        if (!Boolean.TRUE.equals(combo.getClientProperty(PROP_COMBO_STYLED))) {
            combo.putClientProperty(PROP_COMBO_STYLED, Boolean.TRUE);
            combo.setRenderer(new DefaultListCellRenderer() {
                private static final long serialVersionUID = 1L;

                @Override
                public Component getListCellRendererComponent(
                        JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
                    JLabel lbl = (JLabel) super.getListCellRendererComponent(
                            list, value, index, isSelected, cellHasFocus);
                    ThemePalette cur = ThemeManager.current();
                    lbl.setFont(DarkTheme.UI_FONT);
                    lbl.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
                    if (isSelected) {
                        lbl.setBackground(cur.primaryStart);
                        lbl.setForeground(cur.btnPrimaryFg);
                    } else {
                        lbl.setBackground(index < 0 ? cur.inputBg : cur.surfaceBg);
                        lbl.setForeground(cur.textPrimary);
                    }
                    return lbl;
                }
            });
        }
        combo.setBorder(new RoundedInputBorder(new Insets(2, 6, 2, 4), 9, combo));
        combo.repaint();
    }

    public static void styleSpinner(JSpinner spinner) {
        if (spinner == null) {
            return;
        }
        ThemePalette p = ThemeManager.current();
        spinner.setBorder(new RoundedInputBorder(new Insets(1, 4, 1, 4), 9, null));
        spinner.setBackground(p.inputBg);
        if (spinner.getEditor() instanceof JSpinner.DefaultEditor editor) {
            editor.getTextField().setBackground(p.inputBg);
            editor.getTextField().setForeground(p.textPrimary);
            editor.getTextField().setCaretColor(p.textPrimary);
            editor.getTextField().setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        }
    }

    public static void styleCheckBox(JCheckBox checkBox, Color background) {
        if (checkBox == null) {
            return;
        }
        ThemePalette p = ThemeManager.current();
        checkBox.setOpaque(background != null);
        if (background != null) {
            checkBox.setBackground(background);
        }
        checkBox.setForeground(p.textPrimary);
        checkBox.setFont(DarkTheme.UI_FONT);
        checkBox.setFocusPainted(false);
        checkBox.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
    }

    public static void styleTabbedPane(JTabbedPane tabbedPane) {
        if (tabbedPane == null) {
            return;
        }
        ThemePalette p = ThemeManager.current();
        if (!(tabbedPane.getUI() instanceof ModernTabbedPaneUI)) {
            tabbedPane.setUI(new ModernTabbedPaneUI());
        }
        tabbedPane.setOpaque(false);
        tabbedPane.setBackground(p.sidebarBg);
        tabbedPane.setForeground(p.textPrimary);
        tabbedPane.setFont(DarkTheme.UI_FONT_BOLD);
        tabbedPane.setFocusable(false);
        tabbedPane.repaint();
    }

    public static void styleProgressBar(JProgressBar bar) {
        if (bar == null) {
            return;
        }
        ThemePalette p = ThemeManager.current();
        if (!(bar.getUI() instanceof ModernProgressBarUI)) {
            bar.setUI(new ModernProgressBarUI());
        }
        bar.setOpaque(false);
        bar.setBackground(p.inputBg);
        bar.setForeground(p.primaryStart);
        bar.setFont(DarkTheme.UI_FONT.deriveFont(12f));
        bar.setStringPainted(true);
        bar.setBorder(BorderFactory.createEmptyBorder());
    }

    /**
     * Walks open window component trees after a theme switch so standard/styled subcomponents
     * (scrollbars, buttons, tabs, combos, inputs) update immediately.
     */
    public static void refreshWindowColors(Window window, ThemePalette p) {
        if (window == null || p == null) {
            return;
        }
        refreshTree(window, p);
    }

    private static void refreshTree(Component c, ThemePalette p) {
        if (c instanceof JButton btn && btn.getUI() instanceof ModernButtonUI) {
            btn.repaint();
        } else if (c instanceof JTabbedPane tp && tp.getUI() instanceof ModernTabbedPaneUI) {
            tp.setBackground(p.sidebarBg);
            tp.setForeground(p.textPrimary);
            tp.repaint();
        } else if (c instanceof JComboBox<?> combo && combo.getUI() instanceof ModernComboBoxUI) {
            combo.setBackground(p.inputBg);
            combo.setForeground(p.textPrimary);
            combo.repaint();
        } else if (c instanceof JScrollBar bar && bar.getUI() instanceof ModernScrollBarUI) {
            bar.repaint();
        } else if (c instanceof JProgressBar bar && bar.getUI() instanceof ModernProgressBarUI) {
            bar.setBackground(p.inputBg);
            bar.repaint();
        } else if (c instanceof JCheckBox cb) {
            cb.setForeground(p.textPrimary);
        } else if (c instanceof JSplitPane sp && sp.getUI() instanceof ModernSplitPaneUI) {
            sp.repaint();
        } else if (c instanceof JTextComponent tc && tc.getBorder() instanceof RoundedInputBorder) {
            tc.setBackground(p.inputBg);
            tc.setForeground(p.textPrimary);
            tc.setCaretColor(p.textPrimary);
            tc.setSelectionColor(p.primaryStart);
            tc.setSelectedTextColor(p.selectionForeground());
        }
        if (c instanceof Container container) {
            for (Component child : container.getComponents()) {
                refreshTree(child, p);
            }
        }
    }

    /**
     * Custom antialiased rounded {@link JButton} painter with smooth hover/press interpolation
     * and guaranteed readable contrast in both light and dark themes.
     */
    public static final class ModernButtonUI extends BasicButtonUI {

        private JButton button;
        private float hoverProgress = 0f;
        private float pressProgress = 0f;
        private boolean hovered = false;
        private Timer animTimer;
        private MouseAdapter mouseAdapter;
        private HierarchyListener hierarchyListener;

        @Override
        public void installUI(JComponent c) {
            super.installUI(c);
            button = (JButton) c;
            animTimer = new Timer(20, e -> stepAnimation());
            animTimer.setCoalesce(true);

            mouseAdapter = new MouseAdapter() {
                @Override
                public void mouseEntered(MouseEvent e) {
                    hovered = true;
                    ensureAnimating();
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    hovered = false;
                    ensureAnimating();
                }

                @Override
                public void mousePressed(MouseEvent e) {
                    ensureAnimating();
                }

                @Override
                public void mouseReleased(MouseEvent e) {
                    ensureAnimating();
                }
            };
            button.addMouseListener(mouseAdapter);

            hierarchyListener = e -> {
                if ((e.getChangeFlags() & HierarchyEvent.DISPLAYABILITY_CHANGED) != 0
                        && !button.isDisplayable()) {
                    stopTimer();
                }
            };
            button.addHierarchyListener(hierarchyListener);
        }

        @Override
        public void uninstallUI(JComponent c) {
            stopTimer();
            if (mouseAdapter != null) {
                c.removeMouseListener(mouseAdapter);
            }
            if (hierarchyListener != null) {
                c.removeHierarchyListener(hierarchyListener);
            }
            super.uninstallUI(c);
            button = null;
        }

        private void ensureAnimating() {
            if (button != null && button.isDisplayable() && animTimer != null && !animTimer.isRunning()) {
                animTimer.start();
            }
        }

        private void stopTimer() {
            if (animTimer != null && animTimer.isRunning()) {
                animTimer.stop();
            }
        }

        private void stepAnimation() {
            if (button == null || !button.isDisplayable()) {
                stopTimer();
                return;
            }
            ButtonModel model = button.getModel();
            float targetHover = (hovered && button.isEnabled()) ? 1f : 0f;
            float targetPress = (model.isArmed() && model.isPressed() && button.isEnabled()) ? 1f : 0f;

            hoverProgress += (targetHover - hoverProgress) * 0.35f;
            pressProgress += (targetPress - pressProgress) * 0.45f;

            boolean doneHover = Math.abs(targetHover - hoverProgress) < 0.02f;
            boolean donePress = Math.abs(targetPress - pressProgress) < 0.02f;
            if (doneHover) {
                hoverProgress = targetHover;
            }
            if (donePress) {
                pressProgress = targetPress;
            }
            button.repaint();
            if (doneHover && donePress) {
                stopTimer();
            }
        }

        @Override
        public void paint(Graphics g, JComponent c) {
            AbstractButton b = (AbstractButton) c;
            ThemePalette p = ThemeManager.current();
            Object styleObj = b.getClientProperty(PROP_BUTTON_STYLE);
            DarkTheme.ButtonStyle style = styleObj instanceof DarkTheme.ButtonStyle bs
                    ? bs
                    : DarkTheme.ButtonStyle.SECONDARY;
            Object radObj = b.getClientProperty(PROP_BUTTON_RADIUS);
            int radius = radObj instanceof Integer r ? r : 10;

            int w = b.getWidth();
            int h = b.getHeight();
            if (w <= 0 || h <= 0) {
                return;
            }

            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                int arc = Math.min(radius, Math.min(w, h));
                RoundRectangle2D.Float shape = new RoundRectangle2D.Float(0.5f, 0.5f, w - 1f, h - 1f, arc, arc);
                boolean enabled = b.isEnabled();
                boolean pressed = b.getModel().isArmed() && b.getModel().isPressed();
                float effectiveHover = hovered ? Math.max(hoverProgress, 0.15f) : hoverProgress;
                float effectivePress = pressed ? Math.max(pressProgress, 0.4f) : pressProgress;

                Color fg;
                Color borderColor;
                if (style == DarkTheme.ButtonStyle.PRIMARY) {
                    if (!enabled) {
                        g2.setColor(p.btnPrimaryDisabledBg);
                        g2.fill(shape);
                        borderColor = p.btnPrimaryDisabledBorder;
                        fg = p.btnDisabledFg;
                    } else {
                        if (p.hasPrimaryGradient()) {
                            Color c1 = blend(p.primaryStart, p.primaryHover, effectiveHover * 0.4f);
                            Color c2 = blend(p.primaryEnd, p.primaryHover, effectiveHover * 0.4f);
                            c1 = blend(c1, p.primaryPressed, effectivePress);
                            c2 = blend(c2, p.primaryPressed, effectivePress);
                            g2.setPaint(new GradientPaint(0, 0, c1, w, h, c2));
                        } else {
                            Color fill = blend(p.primaryStart, p.primaryHover, effectiveHover);
                            fill = blend(fill, p.primaryPressed, effectivePress);
                            g2.setColor(fill);
                        }
                        g2.fill(shape);
                        borderColor = p.hasGlowingBorders()
                                ? blend(p.primaryStart, p.accentHighlight, 0.3f + 0.3f * effectiveHover)
                                : blend(p.primaryStart, p.primaryHover, effectiveHover);
                        fg = p.btnPrimaryFg;
                    }
                } else if (style == DarkTheme.ButtonStyle.DANGER) {
                    if (!enabled) {
                        g2.setColor(p.btnDangerDisabledBg);
                        g2.fill(shape);
                        borderColor = p.btnDangerDisabledBorder;
                        fg = p.btnDisabledFg;
                    } else {
                        Color fill = blend(p.btnDangerBg, p.btnDangerHover, effectiveHover);
                        fill = blend(fill, p.btnDangerPressed, effectivePress);
                        g2.setColor(fill);
                        g2.fill(shape);
                        borderColor = p.btnDangerBorder;
                        fg = p.btnDangerFg;
                    }
                } else {
                    if (!enabled) {
                        g2.setColor(p.btnSecondaryDisabledBg);
                        g2.fill(shape);
                        borderColor = p.btnSecondaryDisabledBorder;
                        fg = p.btnDisabledFg;
                    } else {
                        Color fill = blend(p.btnSecondaryBg, p.btnSecondaryHover, effectiveHover);
                        fill = blend(fill, p.btnSecondaryPressed, effectivePress);
                        g2.setColor(fill);
                        g2.fill(shape);
                        borderColor = blend(p.btnSecondaryBorder, p.accentHighlight,
                                p.hasGlowingBorders() ? effectiveHover * 0.45f : 0f);
                        fg = p.btnSecondaryFg;
                    }
                }

                g2.setStroke(new BasicStroke(1f));
                g2.setColor(borderColor);
                g2.draw(shape);

                String text = b.getText();
                boolean menuBtn = Boolean.TRUE.equals(b.getClientProperty(PROP_MENU_BUTTON));
                if (menuBtn) {
                    g2.setFont(b.getFont());
                    FontMetrics fm = g2.getFontMetrics();
                    int textWidth = text != null ? fm.stringWidth(text) : 0;
                    int iconW = 11;
                    int gap1 = textWidth > 0 ? 6 : 0;
                    int gap2 = 6;
                    int chevW = 7;
                    int totalW = iconW + gap1 + textWidth + gap2 + chevW;
                    float startX = (w - totalW) / 2f;
                    float cy = h / 2f;

                    g2.setColor(fg);
                    g2.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    for (int row = -1; row <= 1; row++) {
                        float ly = cy + row * 3.4f;
                        g2.draw(new java.awt.geom.Line2D.Float(startX, ly, startX + iconW, ly));
                    }

                    if (text != null && !text.isEmpty()) {
                        int textX = Math.round(startX + iconW + gap1);
                        int textY = (h - fm.getHeight()) / 2 + fm.getAscent();
                        g2.drawString(text, textX, textY);
                    }

                    float cx = startX + iconW + gap1 + textWidth + gap2 + chevW / 2f;
                    Path2D.Float chevron = new Path2D.Float();
                    chevron.moveTo(cx - 3.5f, cy - 1.5f);
                    chevron.lineTo(cx, cy + 2.2f);
                    chevron.lineTo(cx + 3.5f, cy - 1.5f);
                    g2.setColor(withAlpha(fg, 210));
                    g2.draw(chevron);
                } else if (text != null && !text.isEmpty()) {
                    g2.setFont(b.getFont());
                    FontMetrics fm = g2.getFontMetrics();
                    int textWidth = fm.stringWidth(text);
                    int textX = (w - textWidth) / 2;
                    int textY = (h - fm.getHeight()) / 2 + fm.getAscent();
                    g2.setColor(fg);
                    g2.drawString(text, textX, textY);
                }
            } finally {
                g2.dispose();
            }
        }

        @Override
        public Dimension getPreferredSize(JComponent c) {
            Dimension d = super.getPreferredSize(c);
            if (d != null && Boolean.TRUE.equals(c.getClientProperty(PROP_MENU_BUTTON))) {
                d = new Dimension(d.width + 28, d.height);
            }
            return d;
        }
    }

    /**
     * Rounded border with smooth focus ring highlight.
     */
    public static final class RoundedInputBorder extends AbstractBorder {
        private static final long serialVersionUID = 1L;
        private final Insets padding;
        private final int radius;
        private final Component focusTarget;

        public RoundedInputBorder(Insets padding, int radius, Component focusTarget) {
            this.padding = padding != null ? padding : new Insets(5, 8, 5, 8);
            this.radius = radius;
            this.focusTarget = focusTarget;
        }

        @Override
        public Insets getBorderInsets(Component c) {
            return new Insets(padding.top, padding.left, padding.bottom, padding.right);
        }

        @Override
        public Insets getBorderInsets(Component c, Insets insets) {
            insets.set(padding.top, padding.left, padding.bottom, padding.right);
            return insets;
        }

        @Override
        public void paintBorder(Component c, Graphics g, int x, int y, int width, int height) {
            ThemePalette p = ThemeManager.current();
            boolean focused = focusTarget != null && focusTarget.hasFocus();
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                RoundRectangle2D.Float rect = new RoundRectangle2D.Float(
                        x + 0.75f, y + 0.75f, width - 1.5f, height - 1.5f, radius, radius);
                if (focused) {
                    g2.setStroke(new BasicStroke(1.6f));
                    if (!p.focusRingStart.equals(p.focusRingEnd)) {
                        g2.setPaint(new GradientPaint(x, y, p.focusRingStart, x + width, y + height, p.focusRingEnd));
                    } else {
                        g2.setColor(p.focusRingStart);
                    }
                } else {
                    g2.setStroke(new BasicStroke(1f));
                    g2.setColor(p.border);
                }
                g2.draw(rect);
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Slim rounded pill scrollbar with zero arrow buttons.
     */
    public static final class ModernScrollBarUI extends BasicScrollBarUI {

        @Override
        protected void installDefaults() {
            super.installDefaults();
            scrollBarWidth = 9;
        }

        @Override
        protected JButton createDecreaseButton(int orientation) {
            return zeroButton();
        }

        @Override
        protected JButton createIncreaseButton(int orientation) {
            return zeroButton();
        }

        private static JButton zeroButton() {
            JButton btn = new JButton();
            Dimension zero = new Dimension(0, 0);
            btn.setPreferredSize(zero);
            btn.setMinimumSize(zero);
            btn.setMaximumSize(zero);
            return btn;
        }

        @Override
        protected void paintTrack(Graphics g, JComponent c, Rectangle trackBounds) {
            ThemePalette p = ThemeManager.current();
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setColor(withAlpha(p.canvasBg, 100));
                g2.fillRect(trackBounds.x, trackBounds.y, trackBounds.width, trackBounds.height);
            } finally {
                g2.dispose();
            }
        }

        @Override
        protected void paintThumb(Graphics g, JComponent c, Rectangle thumbBounds) {
            if (thumbBounds.isEmpty() || !scrollbar.isEnabled()) {
                return;
            }
            ThemePalette p = ThemeManager.current();
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                boolean active = isThumbRollover() || isDragging;
                Color thumbColor = active
                        ? withAlpha(p.textMuted, 200)
                        : withAlpha(p.border, p.lightMode ? 220 : 210);
                int pad = 2;
                int w = Math.max(4, thumbBounds.width - pad * 2);
                int h = Math.max(8, thumbBounds.height - pad * 2);
                g2.setColor(thumbColor);
                g2.fill(new RoundRectangle2D.Float(
                        thumbBounds.x + pad, thumbBounds.y + pad, w, h, w, w));
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Rounded modern {@link JComboBox} UI with custom painted chevron and themed popup.
     */
    public static final class ModernComboBoxUI extends BasicComboBoxUI {

        @Override
        protected JButton createArrowButton() {
            JButton arrow = new JButton() {
                private static final long serialVersionUID = 1L;

                @Override
                public void paintComponent(Graphics g) {
                    ThemePalette p = ThemeManager.current();
                    Graphics2D g2 = (Graphics2D) g.create();
                    try {
                        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                        int w = getWidth();
                        int h = getHeight();
                        int cx = w / 2;
                        int cy = h / 2;
                        Path2D.Float chevron = new Path2D.Float();
                        chevron.moveTo(cx - 4, cy - 2);
                        chevron.lineTo(cx, cy + 2.5f);
                        chevron.lineTo(cx + 4, cy - 2);
                        g2.setStroke(new BasicStroke(1.6f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                        g2.setColor(comboBox != null && comboBox.isEnabled() ? p.textMuted : p.btnDisabledFg);
                        g2.draw(chevron);
                    } finally {
                        g2.dispose();
                    }
                }
            };
            arrow.setOpaque(false);
            arrow.setContentAreaFilled(false);
            arrow.setBorder(BorderFactory.createEmptyBorder());
            arrow.setPreferredSize(new Dimension(22, 22));
            return arrow;
        }

        @Override
        protected ComboPopup createPopup() {
            BasicComboPopup popup = new BasicComboPopup(comboBox) {
                private static final long serialVersionUID = 1L;

                @Override
                public void show() {
                    ThemePalette p = ThemeManager.current();
                    list.setBackground(p.surfaceBg);
                    list.setForeground(p.textPrimary);
                    list.setSelectionBackground(p.primaryStart);
                    list.setSelectionForeground(p.btnPrimaryFg);
                    setBorder(BorderFactory.createLineBorder(p.border, 1));
                    super.show();
                }
            };
            return popup;
        }

        @Override
        public void paintCurrentValueBackground(Graphics g, Rectangle bounds, boolean hasFocus) {
            ThemePalette p = ThemeManager.current();
            g.setColor(p.inputBg);
            g.fillRect(bounds.x, bounds.y, bounds.width, bounds.height);
        }
    }

    /**
     * Clean horizontal {@link JTabbedPane} UI with smooth ease-out sliding active underline.
     */
    public static final class ModernTabbedPaneUI extends BasicTabbedPaneUI {

        private float currentX = -1f;
        private float currentW = -1f;
        private float startX = 0f;
        private float startW = 0f;
        private float targetX = 0f;
        private float targetW = 0f;
        private float animT = 1f;
        private int lastSelectedIndex = -1;
        private int hoveredTab = -1;
        private Timer slideTimer;
        private MouseAdapter mouseTracker;
        private HierarchyListener hierarchyListener;

        @Override
        protected void installDefaults() {
            super.installDefaults();
            tabAreaInsets = new Insets(4, 8, 2, 8);
            selectedTabPadInsets = new Insets(0, 0, 0, 0);
            tabInsets = new Insets(8, 16, 10, 16);
            contentBorderInsets = new Insets(1, 0, 0, 0);
        }

        @Override
        protected void installListeners() {
            super.installListeners();
            slideTimer = new Timer(16, e -> stepSlide());
            slideTimer.setCoalesce(true);

            mouseTracker = new MouseAdapter() {
                @Override
                public void mouseMoved(MouseEvent e) {
                    int idx = tabForCoordinate(tabPane, e.getX(), e.getY());
                    if (idx != hoveredTab) {
                        hoveredTab = idx;
                        tabPane.repaint();
                    }
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    if (hoveredTab != -1) {
                        hoveredTab = -1;
                        tabPane.repaint();
                    }
                }
            };
            tabPane.addMouseMotionListener(mouseTracker);
            tabPane.addMouseListener(mouseTracker);

            hierarchyListener = e -> {
                if ((e.getChangeFlags() & HierarchyEvent.DISPLAYABILITY_CHANGED) != 0
                        && !tabPane.isDisplayable()) {
                    stopSlide();
                }
            };
            tabPane.addHierarchyListener(hierarchyListener);
        }

        @Override
        protected void uninstallListeners() {
            stopSlide();
            if (mouseTracker != null) {
                tabPane.removeMouseMotionListener(mouseTracker);
                tabPane.removeMouseListener(mouseTracker);
            }
            if (hierarchyListener != null) {
                tabPane.removeHierarchyListener(hierarchyListener);
            }
            super.uninstallListeners();
        }

        private void stopSlide() {
            if (slideTimer != null && slideTimer.isRunning()) {
                slideTimer.stop();
            }
        }

        private void stepSlide() {
            if (tabPane == null || !tabPane.isDisplayable()) {
                stopSlide();
                return;
            }
            animT = Math.min(1f, animT + 0.14f);
            float eased = easeOutCubic(animT);
            currentX = startX + (targetX - startX) * eased;
            currentW = startW + (targetW - startW) * eased;
            tabPane.repaint();
            if (animT >= 1f) {
                currentX = targetX;
                currentW = targetW;
                stopSlide();
            }
        }

        @Override
        protected void paintTabArea(Graphics g, int tabPlacement, int selectedIndex) {
            ThemePalette p = ThemeManager.current();
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int tabAreaH = calculateTabAreaHeight(tabPlacement, runCount, maxTabHeight);
                g2.setColor(p.sidebarBg);
                g2.fillRect(0, 0, tabPane.getWidth(), tabAreaH);
                g2.setColor(p.border);
                g2.drawLine(0, tabAreaH - 1, tabPane.getWidth(), tabAreaH - 1);

                super.paintTabArea(g, tabPlacement, selectedIndex);

                if (selectedIndex >= 0 && selectedIndex < rects.length) {
                    Rectangle selRect = rects[selectedIndex];
                    float newTargetX = selRect.x + 8f;
                    float newTargetW = Math.max(18f, selRect.width - 16f);

                    if (currentX < 0f || lastSelectedIndex < 0) {
                        currentX = newTargetX;
                        currentW = newTargetW;
                        targetX = newTargetX;
                        targetW = newTargetW;
                        lastSelectedIndex = selectedIndex;
                    } else if (selectedIndex != lastSelectedIndex
                            || Math.abs(newTargetX - targetX) > 1f
                            || Math.abs(newTargetW - targetW) > 1f) {
                        startX = currentX;
                        startW = currentW;
                        targetX = newTargetX;
                        targetW = newTargetW;
                        lastSelectedIndex = selectedIndex;
                        if (tabPane.isShowing() && slideTimer != null) {
                            animT = 0f;
                            if (!slideTimer.isRunning()) {
                                slideTimer.start();
                            }
                        } else {
                            currentX = targetX;
                            currentW = targetW;
                            animT = 1f;
                        }
                    }

                    int barY = tabAreaH - 3;
                    RoundRectangle2D.Float bar = new RoundRectangle2D.Float(currentX, barY, currentW, 3f, 3f, 3f);
                    if (!p.tabUnderlineStart.equals(p.tabUnderlineEnd)) {
                        g2.setPaint(new GradientPaint(
                                currentX, barY, p.tabUnderlineStart,
                                currentX + currentW, barY, p.tabUnderlineEnd));
                    } else {
                        g2.setColor(p.tabUnderlineStart);
                    }
                    g2.fill(bar);
                }
            } finally {
                g2.dispose();
            }
        }

        @Override
        protected void paintTabBackground(
                Graphics g, int tabPlacement, int tabIndex, int x, int y, int w, int h, boolean isSelected) {
            ThemePalette p = ThemeManager.current();
            if (!isSelected && tabIndex != hoveredTab) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(isSelected ? p.surfaceBg : withAlpha(p.hoverBg, 180));
                g2.fill(new RoundRectangle2D.Float(x + 2, y + 3, w - 4, h - 7, 9, 9));
            } finally {
                g2.dispose();
            }
        }

        @Override
        protected void paintTabBorder(
                Graphics g, int tabPlacement, int tabIndex, int x, int y, int w, int h, boolean isSelected) {
            // Borderless modern tabs; active state is communicated by pill surface and sliding underline.
        }

        @Override
        protected void paintText(
                Graphics g,
                int tabPlacement,
                Font font,
                FontMetrics metrics,
                int tabIndex,
                String title,
                Rectangle textRect,
                boolean isSelected) {
            ThemePalette p = ThemeManager.current();
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
                g2.setFont(isSelected ? font.deriveFont(Font.BOLD) : font);
                boolean enabled = tabPane.isEnabled() && tabPane.isEnabledAt(tabIndex);
                Color fg = !enabled ? p.btnDisabledFg : (isSelected ? p.textPrimary : p.textMuted);
                g2.setColor(fg);
                g2.drawString(title, textRect.x, textRect.y + metrics.getAscent());
            } finally {
                g2.dispose();
            }
        }

        @Override
        protected void paintFocusIndicator(
                Graphics g, int tabPlacement, Rectangle[] rects, int tabIndex,
                Rectangle iconRect, Rectangle textRect, boolean isSelected) {
            // No dashed focus rectangle.
        }

        @Override
        protected void paintContentBorder(Graphics g, int tabPlacement, int selectedIndex) {
            // Clean hairline already painted under tab bar.
        }
    }

    /**
     * Modern rounded progress bar for encrypted file transfers.
     */
    public static final class ModernProgressBarUI extends BasicProgressBarUI {
        @Override
        protected void paintDeterminate(Graphics g, JComponent c) {
            ThemePalette p = ThemeManager.current();
            int w = c.getWidth();
            int h = c.getHeight();
            if (w <= 0 || h <= 0) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                int arc = Math.min(10, h);
                RoundRectangle2D.Float track = new RoundRectangle2D.Float(0, 0, w - 1f, h - 1f, arc, arc);
                g2.setColor(p.inputBg);
                g2.fill(track);

                double pct = progressBar.getPercentComplete();
                int fillW = (int) Math.round(pct * (w - 2));
                if (fillW > 0) {
                    Color barColor = progressBar.getForeground();
                    g2.setColor(barColor != null ? barColor : p.primaryStart);
                    g2.fill(new RoundRectangle2D.Float(1, 1, fillW, h - 2f, arc, arc));
                }

                g2.setColor(p.border);
                g2.draw(track);

                if (progressBar.isStringPainted() && progressBar.getString() != null) {
                    String s = progressBar.getString();
                    g2.setFont(progressBar.getFont());
                    FontMetrics fm = g2.getFontMetrics();
                    int tx = (w - fm.stringWidth(s)) / 2;
                    int ty = (h - fm.getHeight()) / 2 + fm.getAscent();
                    // High-contrast label regardless of theme or fill level
                    g2.setColor(p.lightMode && pct > 0.55 ? Color.WHITE : p.textPrimary);
                    g2.drawString(s, tx, ty);
                }
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Animated ambient backdrop painting theme canvas plus drifting soft radial aurora/sunset
     * glow orbs for Aurora Glass Indigo and Sunset Coral & Gold, and clean surfaces for Paper/Slate.
     */
    public static class AmbientPanel extends JPanel {
        private static final long serialVersionUID = 1L;
        private final boolean subtle;
        private final Timer animTimer;
        private double phase = 0.0;

        public AmbientPanel(boolean subtle) {
            this.subtle = subtle;
            setOpaque(true);
            animTimer = new Timer(33, e -> {
                if (!isShowing() || !ThemeManager.current().hasAmbientOrbs()) {
                    stopAnim();
                    return;
                }
                phase += 0.022;
                repaint();
            });
            animTimer.setCoalesce(true);
        }

        public void syncAnimationWithTheme() {
            if (isDisplayable() && ThemeManager.current().hasAmbientOrbs()) {
                if (!animTimer.isRunning()) {
                    animTimer.start();
                }
            } else {
                stopAnim();
            }
            repaint();
        }

        @Override
        public void addNotify() {
            super.addNotify();
            if (ThemeManager.current().hasAmbientOrbs() && !animTimer.isRunning()) {
                animTimer.start();
            }
        }

        @Override
        public void removeNotify() {
            stopAnim();
            super.removeNotify();
        }

        private void stopAnim() {
            if (animTimer.isRunning()) {
                animTimer.stop();
            }
        }

        @Override
        protected void paintComponent(Graphics g) {
            ThemePalette p = ThemeManager.current();
            int w = getWidth();
            int h = getHeight();
            if (w <= 0 || h <= 0) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
                g2.setColor(p.canvasBg);
                g2.fillRect(0, 0, w, h);

                if (p.hasAmbientOrbs()) {
                    float a1 = subtle ? 0.16f : 0.34f;
                    float a2 = subtle ? 0.13f : 0.28f;
                    float a3 = subtle ? 0.11f : 0.22f;

                    float cx1 = (float) (w * (0.22 + 0.12 * Math.sin(phase * 0.7)));
                    float cy1 = (float) (h * (0.25 + 0.10 * Math.cos(phase * 0.5)));
                    float r1 = Math.max(w, h) * (subtle ? 0.45f : 0.52f);
                    paintOrb(g2, cx1, cy1, r1, p.ambientOrb1, a1);

                    float cx2 = (float) (w * (0.78 + 0.11 * Math.cos(phase * 0.6)));
                    float cy2 = (float) (h * (0.30 + 0.12 * Math.sin(phase * 0.8)));
                    float r2 = Math.max(w, h) * (subtle ? 0.42f : 0.48f);
                    paintOrb(g2, cx2, cy2, r2, p.ambientOrb2, a2);

                    float cx3 = (float) (w * (0.50 + 0.14 * Math.sin(phase * 0.45 + 1.4)));
                    float cy3 = (float) (h * (0.80 + 0.08 * Math.cos(phase * 0.65)));
                    float r3 = Math.max(w, h) * (subtle ? 0.38f : 0.44f);
                    paintOrb(g2, cx3, cy3, r3, p.ambientOrb3, a3);
                }
            } finally {
                g2.dispose();
            }
        }

        private static void paintOrb(
                Graphics2D g2, float cx, float cy, float radius, Color color, float alpha) {
            if (radius <= 1f) {
                return;
            }
            int a = Math.max(0, Math.min(255, Math.round(alpha * 255f)));
            Color center = withAlpha(color, a);
            Color edge = withAlpha(color, 0);
            RadialGradientPaint paint = new RadialGradientPaint(
                    new Point2D.Float(cx, cy),
                    radius,
                    new float[] { 0f, 1f },
                    new Color[] { center, edge },
                    MultipleGradientPaint.CycleMethod.NO_CYCLE);
            g2.setPaint(paint);
            g2.fill(new Ellipse2D.Float(cx - radius, cy - radius, radius * 2f, radius * 2f));
        }
    }

    /**
     * Rounded elevated card container with theme-appropriate border, glowing edge (Aurora/Sunset),
     * or soft warm drop shadow (Warm Editorial Paper).
     */
    public static class ModernCardPanel extends JPanel {
        private static final long serialVersionUID = 1L;
        private final int radius;
        private final boolean elevatedSurface;
        private boolean accentRim;

        public ModernCardPanel(int radius, boolean elevatedSurface) {
            this(radius, elevatedSurface, false);
        }

        public ModernCardPanel(int radius, boolean elevatedSurface, boolean accentRim) {
            this.radius = radius;
            this.elevatedSurface = elevatedSurface;
            this.accentRim = accentRim;
            setOpaque(false);
        }

        public void setAccentRim(boolean accentRim) {
            this.accentRim = accentRim;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            ThemePalette p = ThemeManager.current();
            int w = getWidth();
            int h = getHeight();
            if (w <= 2 || h <= 2) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int pad = p.hasWarmDropShadow() ? 3 : 1;
                float cw = w - pad * 2f;
                float ch = h - pad * 2f;

                if (p.hasWarmDropShadow()) {
                    for (int i = 3; i >= 1; i--) {
                        int a = Math.max(4, 18 - i * 4);
                        g2.setColor(withAlpha(p.cardShadowColor, a));
                        g2.fill(new RoundRectangle2D.Float(
                                pad - i * 0.5f, pad + i * 1.1f, cw + i, ch + i, radius + 1, radius + 1));
                    }
                }

                RoundRectangle2D.Float card = new RoundRectangle2D.Float(pad, pad, cw, ch, radius, radius);
                Color fill = elevatedSurface ? p.surfaceBg : p.sidebarBg;
                if (p.hasAmbientOrbs()) {
                    fill = withAlpha(fill, 232);
                }
                g2.setColor(fill);
                g2.fill(card);

                if (accentRim && p.hasGlowingBorders()) {
                    g2.setStroke(new BasicStroke(1.3f));
                    g2.setPaint(new GradientPaint(pad, pad, p.focusRingStart, w - pad, h - pad, p.focusRingEnd));
                    g2.draw(card);
                } else if (p.hasGlowingBorders()) {
                    g2.setStroke(new BasicStroke(1f));
                    g2.setPaint(new GradientPaint(pad, pad, p.glowBorder, w - pad, h - pad, p.border));
                    g2.draw(card);
                } else {
                    g2.setStroke(new BasicStroke(1f));
                    g2.setColor(p.border);
                    g2.draw(card);
                }
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Vector shield emblem with subtle pulsing glow halo for auth/header screens.
     */
    public static final class ShieldEmblem extends JComponent {
        private static final long serialVersionUID = 1L;
        private final int size;
        private final Timer pulseTimer;
        private double phase = 0.0;

        public ShieldEmblem(int size) {
            this.size = size;
            Dimension dim = new Dimension(size, size);
            setPreferredSize(dim);
            setMinimumSize(dim);
            setMaximumSize(dim);
            setOpaque(false);
            pulseTimer = new Timer(40, e -> {
                if (!isShowing()) {
                    stopPulse();
                    return;
                }
                phase += 0.08;
                repaint();
            });
            pulseTimer.setCoalesce(true);
        }

        @Override
        public void addNotify() {
            super.addNotify();
            if (!pulseTimer.isRunning()) {
                pulseTimer.start();
            }
        }

        @Override
        public void removeNotify() {
            stopPulse();
            super.removeNotify();
        }

        private void stopPulse() {
            if (pulseTimer.isRunning()) {
                pulseTimer.stop();
            }
        }

        @Override
        protected void paintComponent(Graphics g) {
            ThemePalette p = ThemeManager.current();
            int w = getWidth();
            int h = getHeight();
            if (w <= 0 || h <= 0) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                float cx = w / 2f;
                float cy = h / 2f;
                float pulse = (float) (0.5 + 0.5 * Math.sin(phase));

                if (!p.lightMode) {
                    float haloR = Math.min(w, h) * (0.42f + 0.06f * pulse);
                    int alpha = Math.round((p.hasAmbientOrbs() ? 78 : 42) + 32 * pulse);
                    RadialGradientPaint halo = new RadialGradientPaint(
                            new Point2D.Float(cx, cy),
                            haloR,
                            new float[] { 0f, 1f },
                            new Color[] { withAlpha(p.primaryStart, alpha), withAlpha(p.primaryEnd, 0) });
                    g2.setPaint(halo);
                    g2.fill(new Ellipse2D.Float(cx - haloR, cy - haloR, haloR * 2f, haloR * 2f));
                }

                float s = Math.min(w, h) * 0.68f;
                float left = cx - s * 0.44f;
                float right = cx + s * 0.44f;
                float top = cy - s * 0.46f;
                float midY = cy + s * 0.02f;
                float botY = cy + s * 0.48f;

                Path2D.Float shield = new Path2D.Float();
                shield.moveTo(cx, top);
                shield.lineTo(right, top + s * 0.14f);
                shield.curveTo(right, midY + s * 0.12f, cx + s * 0.22f, botY - s * 0.08f, cx, botY);
                shield.curveTo(cx - s * 0.22f, botY - s * 0.08f, left, midY + s * 0.12f, left, top + s * 0.14f);
                shield.closePath();

                if (p.hasPrimaryGradient()) {
                    g2.setPaint(new GradientPaint(left, top, p.primaryStart, right, botY, p.primaryEnd));
                } else {
                    g2.setColor(p.primaryStart);
                }
                g2.fill(shield);

                g2.setStroke(new BasicStroke(Math.max(1.1f, s * 0.045f)));
                g2.setColor(withAlpha(p.lightMode ? Color.WHITE : p.accentHighlight, 180));
                g2.draw(shield);

                // Inner lock keyhole mark
                float kr = s * 0.11f;
                g2.setColor(Color.WHITE);
                g2.fill(new Ellipse2D.Float(cx - kr, cy - kr * 0.8f, kr * 2f, kr * 2f));
                g2.fill(new RoundRectangle2D.Float(cx - kr * 0.45f, cy + kr * 0.5f, kr * 0.9f, kr * 1.4f, 2f, 2f));
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Circular deterministic monogram avatar badge with optional breathing online status ring.
     */
    public static final class AvatarBadge extends JComponent {
        private static final long serialVersionUID = 1L;
        private static final Set<AvatarBadge> ACTIVE_ONLINE_BADGES =
                Collections.newSetFromMap(new WeakHashMap<>());
        private static float pulsePhase = 0f;
        private static final Timer SHARED_PULSE_TIMER = createSharedPulseTimer();

        private String username;
        private boolean online;
        private boolean showStatusDot;
        private final int size;

        public AvatarBadge(String username, int size, boolean online, boolean showStatusDot) {
            this.username = username == null ? "?" : username;
            this.size = size;
            this.online = online;
            this.showStatusDot = showStatusDot;
            Dimension dim = new Dimension(size + 4, size + 4);
            setPreferredSize(dim);
            setMinimumSize(dim);
            setMaximumSize(dim);
            setOpaque(false);
        }

        public void setState(String username, boolean online, boolean showStatusDot) {
            this.username = username == null ? "?" : username;
            this.online = online;
            this.showStatusDot = showStatusDot;
            syncRegistration();
            repaint();
        }

        @Override
        public void addNotify() {
            super.addNotify();
            syncRegistration();
        }

        @Override
        public void removeNotify() {
            ACTIVE_ONLINE_BADGES.remove(this);
            super.removeNotify();
        }

        private void syncRegistration() {
            if (isDisplayable() && online && showStatusDot) {
                ACTIVE_ONLINE_BADGES.add(this);
                if (!SHARED_PULSE_TIMER.isRunning()) {
                    SHARED_PULSE_TIMER.start();
                }
            } else {
                ACTIVE_ONLINE_BADGES.remove(this);
            }
        }

        private static Timer createSharedPulseTimer() {
            Timer t = new Timer(55, e -> {
                pulsePhase += 0.12f;
                int alive = 0;
                for (AvatarBadge badge : ACTIVE_ONLINE_BADGES.toArray(new AvatarBadge[0])) {
                    if (badge != null && badge.isShowing() && badge.online && badge.showStatusDot) {
                        badge.repaint();
                        alive++;
                    } else if (badge != null && !badge.isDisplayable()) {
                        ACTIVE_ONLINE_BADGES.remove(badge);
                    }
                }
                if (alive == 0 && ACTIVE_ONLINE_BADGES.isEmpty()) {
                    ((Timer) e.getSource()).stop();
                }
            });
            t.setCoalesce(true);
            return t;
        }

        @Override
        protected void paintComponent(Graphics g) {
            ThemePalette p = ThemeManager.current();
            int w = getWidth();
            int h = getHeight();
            if (w <= 0 || h <= 0) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                int pad = (w - size) / 2;
                int yPad = (h - size) / 2;

                if (online && showStatusDot) {
                    float glow = (float) (0.5 + 0.5 * Math.sin(pulsePhase));
                    int alpha = Math.round(55 + 75 * glow);
                    g2.setStroke(new BasicStroke(2f));
                    g2.setColor(withAlpha(p.onlineColor, alpha));
                    g2.draw(new Ellipse2D.Float(pad - 1.5f, yPad - 1.5f, size + 3f, size + 3f));
                }

                Color[] grad = p.avatarGradientFor(username);
                Ellipse2D.Float circle = new Ellipse2D.Float(pad, yPad, size, size);
                if (!grad[0].equals(grad[1])) {
                    g2.setPaint(new GradientPaint(pad, yPad, grad[0], pad + size, yPad + size, grad[1]));
                } else {
                    g2.setColor(grad[0]);
                }
                g2.fill(circle);

                String initials = extractInitials(username);
                Font f = DarkTheme.UI_FONT_BOLD.deriveFont(Math.max(10f, size * 0.42f));
                g2.setFont(f);
                FontMetrics fm = g2.getFontMetrics();
                int tx = pad + (size - fm.stringWidth(initials)) / 2;
                int ty = yPad + (size - fm.getHeight()) / 2 + fm.getAscent();
                g2.setColor(p.avatarTextColor());
                g2.drawString(initials, tx, ty);

                if (showStatusDot) {
                    int dot = Math.max(7, Math.round(size * 0.28f));
                    int dx = pad + size - dot + 1;
                    int dy = yPad + size - dot + 1;
                    g2.setColor(p.surfaceBg);
                    g2.fill(new Ellipse2D.Float(dx - 1.5f, dy - 1.5f, dot + 3f, dot + 3f));
                    g2.setColor(online ? p.onlineColor : p.textMuted);
                    g2.fill(new Ellipse2D.Float(dx, dy, dot, dot));
                }
            } finally {
                g2.dispose();
            }
        }

        private static String extractInitials(String raw) {
            if (raw == null || raw.isBlank()) {
                return "?";
            }
            String clean = raw.trim();
            if (clean.startsWith("#")) {
                clean = clean.substring(1).trim();
            }
            if (clean.isEmpty()) {
                return "#";
            }
            String[] parts = clean.split("[\\s_\\-.]+");
            if (parts.length >= 2 && !parts[0].isEmpty() && !parts[1].isEmpty()) {
                return ("" + Character.toUpperCase(parts[0].charAt(0))
                        + Character.toUpperCase(parts[1].charAt(0)));
            }
            return String.valueOf(Character.toUpperCase(clean.charAt(0)));
        }
    }

    /**
     * Compact rounded pill badge reading colors from {@link ThemeManager#current()}.
     */
    public static final class PillBadge extends JLabel {
        private static final long serialVersionUID = 1L;

        public enum Tone {
            NEUTRAL,
            ACCENT,
            SUCCESS,
            WARNING,
            DANGER,
            SOLID_ACCENT
        }

        private Tone tone;
        private boolean showDot;

        public PillBadge(String text, Tone tone, boolean showDot) {
            super(text);
            this.tone = tone;
            this.showDot = showDot;
            setOpaque(false);
            setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
            updatePadding();
        }

        public void setTone(Tone tone) {
            this.tone = tone;
            repaint();
        }

        public void setShowDot(boolean showDot) {
            this.showDot = showDot;
            updatePadding();
            revalidate();
            repaint();
        }

        private void updatePadding() {
            setBorder(BorderFactory.createEmptyBorder(3, showDot ? 18 : 9, 3, 9));
        }

        private Color resolveForeground(ThemePalette p) {
            Tone t = tone != null ? tone : Tone.NEUTRAL;
            return switch (t) {
                case SUCCESS -> p.verifiedFg;
                case WARNING -> p.warningFg;
                case DANGER -> p.dangerFg;
                case SOLID_ACCENT -> p.btnPrimaryFg;
                case ACCENT -> p.lightMode ? p.primaryStart : p.accentHighlight;
                default -> p.textMuted;
            };
        }

        @Override
        public Color getForeground() {
            return resolveForeground(ThemeManager.current());
        }

        @Override
        protected void paintComponent(Graphics g) {
            ThemePalette p = ThemeManager.current();
            int w = getWidth();
            int h = getHeight();
            if (w <= 0 || h <= 0) {
                return;
            }
            Tone t = tone != null ? tone : Tone.NEUTRAL;
            Color bg;
            Color fg = resolveForeground(p);
            Color bd;
            switch (t) {
                case SUCCESS -> {
                    bg = p.verifiedBg;
                    bd = p.verifiedBorder;
                }
                case WARNING -> {
                    bg = p.warningBg;
                    bd = p.warningBorder;
                }
                case DANGER -> {
                    bg = p.dangerBg;
                    bd = p.dangerBorder;
                }
                case SOLID_ACCENT -> {
                    bg = p.primaryStart;
                    bd = p.primaryStart;
                }
                case ACCENT -> {
                    bg = p.lightMode ? p.selectedBg : withAlpha(p.primaryStart, 38);
                    bd = withAlpha(p.accentHighlight, 130);
                }
                default -> {
                    bg = p.inputBg;
                    bd = p.border;
                }
            }

            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                RoundRectangle2D.Float pill = new RoundRectangle2D.Float(0.5f, 0.5f, w - 1f, h - 1f, h - 1f, h - 1f);
                g2.setColor(bg);
                g2.fill(pill);
                g2.setStroke(new BasicStroke(1f));
                g2.setColor(bd);
                g2.draw(pill);

                if (showDot) {
                    int dot = 6;
                    g2.setColor(fg);
                    g2.fill(new Ellipse2D.Float(8, (h - dot) / 2f, dot, dot));
                }
            } finally {
                g2.dispose();
            }
            super.paintComponent(g);
        }
    }

    /**
     * Compact live theme selector combo box synchronized across all open windows via {@link ThemeManager}.
     */
    public static final class ThemeSelector extends JComboBox<ThemePalette> {
        private static final long serialVersionUID = 1L;
        private final boolean compact;
        private boolean updatingFromManager = false;
        private Runnable unsubscribeHandle;

        public ThemeSelector(boolean compact) {
            super(ThemePalette.values());
            this.compact = compact;
            setSelectedItem(ThemeManager.current());
            setFocusable(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setToolTipText("Switch UI theme live across all open windows");
            setUI(new ModernComboBoxUI());
            setFont(DarkTheme.UI_FONT_BOLD.deriveFont(compact ? 11.5f : 12.5f));
            setBorder(new RoundedInputBorder(new Insets(2, 6, 2, 4), 9, this));
            setRenderer(new DefaultListCellRenderer() {
                private static final long serialVersionUID = 1L;

                @Override
                public Component getListCellRendererComponent(
                        JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
                    JPanel row = new JPanel(new BorderLayout(7, 0));
                    row.setOpaque(true);
                    ThemePalette cur = ThemeManager.current();
                    ThemePalette item = value instanceof ThemePalette tp ? tp : cur;
                    if (isSelected) {
                        row.setBackground(cur.primaryStart);
                    } else {
                        row.setBackground(index < 0 ? cur.inputBg : cur.surfaceBg);
                    }
                    row.setBorder(BorderFactory.createEmptyBorder(
                            compact && index < 0 ? 2 : 5, 6, compact && index < 0 ? 2 : 5, 6));

                    JComponent swatch = new JComponent() {
                        private static final long serialVersionUID = 1L;

                        @Override
                        protected void paintComponent(Graphics g) {
                            Graphics2D g2 = (Graphics2D) g.create();
                            try {
                                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                                g2.setPaint(new GradientPaint(0, 0, item.primaryStart, 12, 12, item.accentHighlight));
                                g2.fill(new Ellipse2D.Float(1, 1, 10, 10));
                                g2.setColor(item.canvasBg);
                                g2.draw(new Ellipse2D.Float(1, 1, 10, 10));
                            } finally {
                                g2.dispose();
                            }
                        }
                    };
                    swatch.setPreferredSize(new Dimension(12, 12));
                    swatch.setOpaque(false);

                    JLabel text = new JLabel(compact && index < 0 ? item.shortName : item.displayName);
                    text.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(compact ? 11.5f : 12.5f));
                    text.setForeground(isSelected ? cur.btnPrimaryFg : cur.textPrimary);

                    row.add(swatch, BorderLayout.WEST);
                    row.add(text, BorderLayout.CENTER);
                    return row;
                }
            });

            addActionListener(e -> {
                if (updatingFromManager) {
                    return;
                }
                Object sel = getSelectedItem();
                if (sel instanceof ThemePalette palette && palette != ThemeManager.current()) {
                    ThemeManager.setTheme(palette);
                }
            });
        }

        @Override
        public void addNotify() {
            super.addNotify();
            if (unsubscribeHandle == null) {
                Consumer<ThemePalette> listener = palette -> {
                    updatingFromManager = true;
                    try {
                        if (getSelectedItem() != palette) {
                            setSelectedItem(palette);
                        }
                        repaint();
                    } finally {
                        updatingFromManager = false;
                    }
                };
                unsubscribeHandle = ThemeManager.onThemeChanged(listener);
            }
            updatingFromManager = true;
            try {
                setSelectedItem(ThemeManager.current());
            } finally {
                updatingFromManager = false;
            }
        }

        @Override
        public void removeNotify() {
            if (unsubscribeHandle != null) {
                unsubscribeHandle.run();
                unsubscribeHandle = null;
            }
            super.removeNotify();
        }
    }

    /**
     * Transparent, theme-neutral {@link JSplitPane} UI with no visible divider bar or borders,
     * allowing floating glass cards to sit cleanly over the ambient canvas.
     */
    public static final class ModernSplitPaneUI extends BasicSplitPaneUI {

        @Override
        protected void installDefaults() {
            super.installDefaults();
            if (splitPane != null) {
                splitPane.setOpaque(false);
                splitPane.setBorder(BorderFactory.createEmptyBorder());
            }
            if (divider != null) {
                divider.setBorder(BorderFactory.createEmptyBorder());
            }
        }

        @Override
        public BasicSplitPaneDivider createDefaultDivider() {
            BasicSplitPaneDivider customDivider = new BasicSplitPaneDivider(this) {
                private static final long serialVersionUID = 1L;

                @Override
                public void paint(Graphics g) {
                    // Intentionally empty so the gap between floating cards stays 100% transparent.
                }
            };
            customDivider.setBorder(BorderFactory.createEmptyBorder());
            return customDivider;
        }
    }

    /**
     * Theme-styled popup menu matching all 4 {@link ThemePalette} presets (dark and light), with
     * rounded hover pills, custom-painted checkbox toggles, and subtle hairline dividers.
     */
    public static final class ModernPopupMenu extends JPopupMenu {
        private static final long serialVersionUID = 1L;

        public ModernPopupMenu() {
            applyTheme();
        }

        public void applyTheme() {
            ThemePalette p = ThemeManager.current();
            setOpaque(true);
            setBackground(p.surfaceBg);
            Color outerBorder = p.hasGlowingBorders()
                    ? blend(p.border, p.accentHighlight, 0.25f)
                    : p.border;
            setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(outerBorder, 1),
                    BorderFactory.createEmptyBorder(6, 6, 6, 6)));
            for (Component child : getComponents()) {
                if (child instanceof JMenuItem item) {
                    item.setBackground(p.surfaceBg);
                    item.setForeground(p.textPrimary);
                    item.repaint();
                } else if (child instanceof JComponent jc) {
                    jc.repaint();
                }
            }
            repaint();
        }

        public JMenuItem addActionItem(String text, Runnable action) {
            JMenuItem item = new JMenuItem(text);
            styleMenuItem(item);
            if (action != null) {
                item.addActionListener(e -> action.run());
            }
            add(item);
            return item;
        }

        public JCheckBoxMenuItem addToggleItem(
                String text, boolean initialSelected, Consumer<Boolean> onToggle) {
            JCheckBoxMenuItem item = new JCheckBoxMenuItem(text, initialSelected);
            styleMenuItem(item);
            if (onToggle != null) {
                item.addActionListener(e -> onToggle.accept(item.isSelected()));
            }
            add(item);
            return item;
        }

        public void addDivider() {
            JComponent sep = new JComponent() {
                private static final long serialVersionUID = 1L;

                @Override
                public Dimension getPreferredSize() {
                    return new Dimension(10, 9);
                }

                @Override
                public Dimension getMinimumSize() {
                    return getPreferredSize();
                }

                @Override
                public Dimension getMaximumSize() {
                    return new Dimension(Integer.MAX_VALUE, 9);
                }

                @Override
                protected void paintComponent(Graphics g) {
                    ThemePalette p = ThemeManager.current();
                    int w = getWidth();
                    int h = getHeight();
                    g.setColor(p.surfaceBg);
                    g.fillRect(0, 0, w, h);
                    g.setColor(p.border);
                    int y = h / 2;
                    g.drawLine(6, y, Math.max(6, w - 6), y);
                }
            };
            sep.setOpaque(true);
            add(sep);
        }

        private static void styleMenuItem(JMenuItem item) {
            ThemePalette p = ThemeManager.current();
            item.setUI(new ModernMenuItemUI());
            item.setFont(DarkTheme.UI_FONT);
            item.setOpaque(true);
            item.setBackground(p.surfaceBg);
            item.setForeground(p.textPrimary);
            item.setBorder(BorderFactory.createEmptyBorder(0, 0, 0, 0));
            item.setBorderPainted(false);
            item.setFocusPainted(false);
            item.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        }

        @Override
        public void show(Component invoker, int x, int y) {
            applyTheme();
            super.show(invoker, x, y);
        }
    }

    private static final class ModernMenuItemUI extends BasicMenuItemUI {

        @Override
        protected void installDefaults() {
            super.installDefaults();
            ThemePalette p = ThemeManager.current();
            selectionBackground = p.hoverBg;
            selectionForeground = p.textPrimary;
            acceleratorForeground = p.textMuted;
            acceleratorSelectionForeground = p.textPrimary;
            defaultTextIconGap = 8;
        }

        @Override
        public Dimension getPreferredSize(JComponent c) {
            JMenuItem item = (JMenuItem) c;
            Font font = item.getFont() != null ? item.getFont() : DarkTheme.UI_FONT;
            FontMetrics fm = item.getFontMetrics(font);
            String text = item.getText() == null ? "" : item.getText();
            int textW = fm.stringWidth(text);
            int leftPad = (item instanceof JCheckBoxMenuItem) ? 35 : 12;
            int rightPad = 18;
            int height = (item instanceof JCheckBoxMenuItem) ? 32 : 30;
            return new Dimension(leftPad + textW + rightPad, height);
        }

        @Override
        public void paint(Graphics g, JComponent c) {
            JMenuItem item = (JMenuItem) c;
            ThemePalette p = ThemeManager.current();
            int w = item.getWidth();
            int h = item.getHeight();
            if (w <= 0 || h <= 0) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                g2.setColor(p.surfaceBg);
                g2.fillRect(0, 0, w, h);

                boolean enabled = item.isEnabled();
                boolean armed = enabled && item.getModel().isArmed();
                if (armed) {
                    RoundRectangle2D.Float pill = new RoundRectangle2D.Float(1f, 1f, w - 2f, h - 2f, 8f, 8f);
                    g2.setColor(p.hoverBg);
                    g2.fill(pill);
                    if (p.hasGlowingBorders()) {
                        g2.setStroke(new BasicStroke(1f));
                        g2.setColor(withAlpha(p.glowBorder, 140));
                        g2.draw(pill);
                    }
                }

                int textX;
                if (item instanceof JCheckBoxMenuItem cb) {
                    float bx = 10f;
                    float by = (h - 15f) / 2f;
                    RoundRectangle2D.Float box = new RoundRectangle2D.Float(bx, by, 15f, 15f, 4.5f, 4.5f);
                    if (cb.isSelected()) {
                        if (p.hasPrimaryGradient()) {
                            g2.setPaint(new GradientPaint(bx, by, p.primaryStart, bx + 15f, by + 15f, p.primaryEnd));
                        } else {
                            g2.setColor(p.primaryStart);
                        }
                        g2.fill(box);
                        Path2D.Float check = new Path2D.Float();
                        check.moveTo(bx + 3.4f, by + 7.7f);
                        check.lineTo(bx + 6.4f, by + 10.8f);
                        check.lineTo(bx + 11.6f, by + 4.5f);
                        g2.setColor(p.btnPrimaryFg);
                        g2.setStroke(new BasicStroke(1.8f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                        g2.draw(check);
                    } else {
                        g2.setColor(p.inputBg);
                        g2.fill(box);
                        g2.setStroke(new BasicStroke(1f));
                        g2.setColor(armed ? p.accentHighlight : p.border);
                        g2.draw(box);
                    }
                    textX = 35;
                } else {
                    textX = 12;
                }

                String text = item.getText();
                if (text != null && !text.isEmpty()) {
                    Font font = item.getFont() != null ? item.getFont() : DarkTheme.UI_FONT;
                    g2.setFont(font);
                    FontMetrics fm = g2.getFontMetrics();
                    int textY = (h - fm.getHeight()) / 2 + fm.getAscent();
                    g2.setColor(enabled ? p.textPrimary : p.btnDisabledFg);
                    g2.drawString(text, textX, textY);
                }
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Smooth antialiased rounded notification card/pill (12px radius, subtle 1px theme-aware
     * border, translucent tinted background, generous padding) for offline/security status notices.
     */
    public static final class RoundedNoticeBanner extends JPanel {
        private static final long serialVersionUID = 1L;
        private final JLabel label = new JLabel();
        private boolean danger;

        public RoundedNoticeBanner() {
            setOpaque(false);
            setLayout(new BorderLayout(10, 0));
            setBorder(BorderFactory.createEmptyBorder(9, 14, 9, 14));
            label.setFont(DarkTheme.UI_FONT_BOLD);
            add(label, BorderLayout.CENTER);
        }

        public void setMessage(String text, boolean danger) {
            this.danger = danger;
            label.setText(text == null ? "" : text);
            applyStyle();
        }

        public void setBannerText(String text) {
            label.setText(text == null ? "" : text);
            repaint();
        }

        public String getBannerText() {
            return label.getText();
        }

        public void applyStyle(boolean danger) {
            this.danger = danger;
            applyStyle();
        }

        public void applyStyle() {
            ThemePalette p = ThemeManager.current();
            label.setForeground(danger ? p.dangerFg : p.warningFg);
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            ThemePalette p = ThemeManager.current();
            int w = getWidth();
            int h = getHeight();
            if (w <= 2 || h <= 2) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                RoundRectangle2D.Float rect = new RoundRectangle2D.Float(
                        0.5f, 0.5f, w - 1f, h - 1f, 12f, 12f);
                Color baseBg = danger ? p.dangerBg : p.warningBg;
                Color baseBorder = danger ? p.dangerBorder : p.warningBorder;
                g2.setColor(withAlpha(baseBg, p.lightMode ? 232 : 205));
                g2.fill(rect);
                g2.setStroke(new BasicStroke(1f));
                g2.setColor(withAlpha(baseBorder, p.lightMode ? 185 : 195));
                g2.draw(rect);
            } finally {
                g2.dispose();
            }
        }
    }
}
