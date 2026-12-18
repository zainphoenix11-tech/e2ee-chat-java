package com.e2ee.client.ui;

import javax.swing.AbstractButton;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JProgressBar;
import javax.swing.JTabbedPane;
import javax.swing.UIManager;
import javax.swing.border.Border;
import javax.swing.border.LineBorder;
import javax.swing.plaf.BorderUIResource;
import javax.swing.plaf.ColorUIResource;
import javax.swing.plaf.basic.BasicTabbedPaneUI;
import javax.swing.plaf.metal.DefaultMetalTheme;
import javax.swing.plaf.metal.MetalButtonUI;
import javax.swing.plaf.metal.MetalLookAndFeel;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Insets;
import java.awt.Rectangle;
import java.beans.PropertyChangeEvent;
import java.beans.PropertyChangeListener;

/**
 * Manual dark-theme palette configured via {@link UIManager} colors.
 * Avoids third-party LookAndFeel JARs and avoids emojis for consistent Swing rendering.
 */
public final class DarkTheme {

    public enum ButtonStyle {
        PRIMARY,
        SECONDARY,
        DANGER
    }

    public static final Color BG_PRIMARY = new Color(0x18, 0x1A, 0x20);
    public static final Color BG_PANEL = new Color(0x20, 0x23, 0x2B);
    public static final Color BG_SURFACE = new Color(0x28, 0x2C, 0x36);
    public static final Color BORDER = new Color(0x3A, 0x40, 0x50);
    public static final Color TEXT_PRIMARY = new Color(0xE6, 0xE8, 0xEF);
    public static final Color TEXT_MUTED = new Color(0x9A, 0xA2, 0xB2);
    public static final Color ACCENT = new Color(0x4F, 0x8C, 0xFF);
    public static final Color SUCCESS_BG = new Color(0x16, 0x3D, 0x2B);
    public static final Color SUCCESS_FG = new Color(0x6E, 0xE7, 0xB7);
    public static final Color WARNING_BG = new Color(0x4A, 0x35, 0x18);
    public static final Color WARNING_FG = new Color(0xFF, 0xD2, 0x7D);
    public static final Color DANGER_BG = new Color(0x4A, 0x18, 0x1E);
    public static final Color DANGER_FG = new Color(0xFF, 0xB4, 0xBC);
    public static final Color DANGER = new Color(0xE0, 0x52, 0x60);

    public static final Color BTN_PRIMARY_BG = new Color(0x25, 0x63, 0xEB);
    public static final Color BTN_PRIMARY_FG = Color.WHITE;
    public static final Color BTN_PRIMARY_BORDER = new Color(0x3B, 0x82, 0xF6);
    public static final Color BTN_PRIMARY_PRESSED = new Color(0x1D, 0x4E, 0xD8);
    public static final Color BTN_PRIMARY_DISABLED_BG = new Color(0x1E, 0x30, 0x52);
    public static final Color BTN_PRIMARY_DISABLED_BORDER = new Color(0x2C, 0x42, 0x6B);

    public static final Color BTN_SECONDARY_BG = new Color(0x2D, 0x33, 0x42);
    public static final Color BTN_SECONDARY_FG = new Color(0xF1, 0xF5, 0xF9);
    public static final Color BTN_SECONDARY_BORDER = new Color(0x47, 0x51, 0x66);
    public static final Color BTN_SECONDARY_PRESSED = new Color(0x3B, 0x43, 0x56);
    public static final Color BTN_SECONDARY_DISABLED_BG = new Color(0x23, 0x27, 0x32);
    public static final Color BTN_SECONDARY_DISABLED_BORDER = new Color(0x32, 0x38, 0x46);

    public static final Color BTN_DANGER_BG = new Color(0x5C, 0x1D, 0x26);
    public static final Color BTN_DANGER_FG = new Color(0xFF, 0xD6, 0xDA);
    public static final Color BTN_DANGER_BORDER = new Color(0xB8, 0x3B, 0x4B);
    public static final Color BTN_DANGER_PRESSED = new Color(0x74, 0x24, 0x30);
    public static final Color BTN_DANGER_DISABLED_BG = new Color(0x33, 0x1A, 0x1F);
    public static final Color BTN_DANGER_DISABLED_BORDER = new Color(0x5A, 0x2A, 0x33);

    public static final Color BTN_DISABLED_FG = new Color(0xA6, 0xAE, 0xBE);

    private static final Insets DEFAULT_BUTTON_PADDING = new Insets(5, 12, 5, 12);
    private static final String PROP_BUTTON_STYLE = "e2ee.buttonStyle";
    private static final String PROP_BUTTON_PADDING = "e2ee.buttonPadding";

    public static final Font UI_FONT = new Font(Font.SANS_SERIF, Font.PLAIN, 13);
    public static final Font UI_FONT_BOLD = new Font(Font.SANS_SERIF, Font.BOLD, 13);
    public static final Font MONO_FONT = new Font(Font.MONOSPACED, Font.PLAIN, 13);

    private DarkTheme() {
    }

    public static void apply() {
        String crossPlatformLaf = UIManager.getCrossPlatformLookAndFeelClassName();
        try {
            if (MetalLookAndFeel.class.getName().equals(crossPlatformLaf)) {
                // DefaultMetalTheme avoids OceanTheme's light gradient on buttons and scrollbars.
                MetalLookAndFeel.setCurrentTheme(new DefaultMetalTheme());
            }
            UIManager.setLookAndFeel(crossPlatformLaf);
        } catch (Exception ignored) {
            // Keep existing LookAndFeel if installation fails.
        }

        ColorUIResource bgPrimary = new ColorUIResource(BG_PRIMARY);
        ColorUIResource bgPanel = new ColorUIResource(BG_PANEL);
        ColorUIResource bgSurface = new ColorUIResource(BG_SURFACE);
        ColorUIResource fgPrimary = new ColorUIResource(TEXT_PRIMARY);
        ColorUIResource accent = new ColorUIResource(ACCENT);

        UIManager.put("control", bgPanel);
        UIManager.put("Panel.background", bgPanel);
        UIManager.put("Panel.foreground", fgPrimary);
        UIManager.put("OptionPane.background", bgPanel);
        UIManager.put("OptionPane.messageForeground", fgPrimary);
        UIManager.put("Label.foreground", fgPrimary);
        UIManager.put("Label.font", UI_FONT);

        UIManager.put("TextField.background", bgSurface);
        UIManager.put("TextField.foreground", fgPrimary);
        UIManager.put("TextField.caretForeground", fgPrimary);
        UIManager.put("TextField.selectionBackground", accent);
        UIManager.put("TextField.selectionForeground", fgPrimary);
        UIManager.put("TextField.border", new LineBorder(BORDER, 1));
        UIManager.put("TextField.font", UI_FONT);

        UIManager.put("PasswordField.background", bgSurface);
        UIManager.put("PasswordField.foreground", fgPrimary);
        UIManager.put("PasswordField.caretForeground", fgPrimary);
        UIManager.put("PasswordField.selectionBackground", accent);
        UIManager.put("PasswordField.selectionForeground", fgPrimary);
        UIManager.put("PasswordField.border", new LineBorder(BORDER, 1));
        UIManager.put("PasswordField.font", UI_FONT);

        UIManager.put("TextArea.background", bgPrimary);
        UIManager.put("TextArea.foreground", fgPrimary);
        UIManager.put("TextArea.caretForeground", fgPrimary);
        UIManager.put("TextArea.selectionBackground", accent);
        UIManager.put("TextArea.selectionForeground", fgPrimary);
        UIManager.put("TextArea.font", MONO_FONT);

        UIManager.put("TextPane.background", bgPrimary);
        UIManager.put("TextPane.foreground", fgPrimary);
        UIManager.put("TextPane.caretForeground", fgPrimary);
        UIManager.put("TextPane.selectionBackground", accent);
        UIManager.put("TextPane.selectionForeground", fgPrimary);

        UIManager.put("ComboBox.background", bgSurface);
        UIManager.put("ComboBox.foreground", fgPrimary);
        UIManager.put("ComboBox.selectionBackground", accent);
        UIManager.put("ComboBox.selectionForeground", fgPrimary);
        UIManager.put("ComboBox.font", UI_FONT);

        UIManager.put("List.background", bgSurface);
        UIManager.put("List.foreground", fgPrimary);
        UIManager.put("List.selectionBackground", accent);
        UIManager.put("List.selectionForeground", fgPrimary);
        UIManager.put("List.font", UI_FONT);

        UIManager.put("ScrollPane.background", bgPanel);
        UIManager.put("ScrollPane.border", new LineBorder(BORDER, 1));
        UIManager.put("Viewport.background", bgPrimary);

        UIManager.put("Button.background", new ColorUIResource(BTN_SECONDARY_BG));
        UIManager.put("Button.foreground", new ColorUIResource(BTN_SECONDARY_FG));
        UIManager.put("Button.select", new ColorUIResource(BTN_SECONDARY_PRESSED));
        UIManager.put("Button.focus", accent);
        UIManager.put("Button.disabledText", new ColorUIResource(BTN_DISABLED_FG));
        UIManager.put("Button.border", new BorderUIResource(createButtonBorder(
                BTN_SECONDARY_BORDER, DEFAULT_BUTTON_PADDING)));
        UIManager.put("Button.font", UI_FONT_BOLD);

        UIManager.put("TabbedPane.background", bgPanel);
        UIManager.put("TabbedPane.foreground", fgPrimary);
        UIManager.put("TabbedPane.selected", bgSurface);
        UIManager.put("TabbedPane.contentAreaColor", bgPanel);
        UIManager.put("TabbedPane.tabAreaBackground", bgPanel);
        UIManager.put("TabbedPane.unselectedBackground", bgPrimary);
        UIManager.put("TabbedPane.highlight", new ColorUIResource(BORDER));
        UIManager.put("TabbedPane.light", new ColorUIResource(BORDER));
        UIManager.put("TabbedPane.shadow", new ColorUIResource(BORDER));
        UIManager.put("TabbedPane.darkShadow", bgPrimary);
        UIManager.put("TabbedPane.focus", accent);
        UIManager.put("TabbedPane.selectHighlight", accent);
        UIManager.put("TabbedPane.contentBorderInsets", new Insets(1, 1, 1, 1));
        UIManager.put("TabbedPane.font", UI_FONT_BOLD);

        UIManager.put("ProgressBar.background", bgPrimary);
        UIManager.put("ProgressBar.foreground", accent);
        UIManager.put("ProgressBar.selectionBackground", fgPrimary);
        UIManager.put("ProgressBar.selectionForeground", fgPrimary);
        UIManager.put("ProgressBar.border", new LineBorder(BORDER, 1));
        UIManager.put("ProgressBar.font", UI_FONT);
    }

    /**
     * Styles a {@link JButton} for flat, high-contrast dark-theme rendering in both enabled and
     * disabled states.
     */
    public static void styleButton(JButton button, ButtonStyle style) {
        styleButton(button, style, DEFAULT_BUTTON_PADDING);
    }

    /**
     * Styles a {@link JButton} with custom inner padding for compact or standard layouts.
     */
    public static void styleButton(JButton button, ButtonStyle style, Insets padding) {
        if (button == null || style == null) {
            return;
        }
        Insets resolvedPadding = padding != null ? padding : DEFAULT_BUTTON_PADDING;
        button.setUI(new FlatButtonUI(pressedColorFor(style), BTN_DISABLED_FG));
        button.setOpaque(true);
        button.setContentAreaFilled(true);
        button.setBorderPainted(true);
        button.setFocusPainted(false);
        if (button.getFont() == null) {
            button.setFont(UI_FONT_BOLD);
        }
        button.putClientProperty(PROP_BUTTON_STYLE, style);
        button.putClientProperty(PROP_BUTTON_PADDING, resolvedPadding);
        applyButtonStateColors(button, style, resolvedPadding);

        for (PropertyChangeListener listener : button.getPropertyChangeListeners("enabled")) {
            if (listener instanceof ButtonEnabledListener) {
                button.removePropertyChangeListener("enabled", listener);
            }
        }
        button.addPropertyChangeListener("enabled", new ButtonEnabledListener());
    }

    private static void applyButtonStateColors(JButton button, ButtonStyle style, Insets padding) {
        boolean enabled = button.isEnabled();
        Color bg;
        Color fg;
        Color borderColor;
        switch (style) {
            case PRIMARY -> {
                bg = enabled ? BTN_PRIMARY_BG : BTN_PRIMARY_DISABLED_BG;
                fg = enabled ? BTN_PRIMARY_FG : BTN_DISABLED_FG;
                borderColor = enabled ? BTN_PRIMARY_BORDER : BTN_PRIMARY_DISABLED_BORDER;
            }
            case DANGER -> {
                bg = enabled ? BTN_DANGER_BG : BTN_DANGER_DISABLED_BG;
                fg = enabled ? BTN_DANGER_FG : BTN_DISABLED_FG;
                borderColor = enabled ? BTN_DANGER_BORDER : BTN_DANGER_DISABLED_BORDER;
            }
            case SECONDARY -> {
                bg = enabled ? BTN_SECONDARY_BG : BTN_SECONDARY_DISABLED_BG;
                fg = enabled ? BTN_SECONDARY_FG : BTN_DISABLED_FG;
                borderColor = enabled ? BTN_SECONDARY_BORDER : BTN_SECONDARY_DISABLED_BORDER;
            }
            default -> throw new IllegalArgumentException("Unknown button style: " + style);
        }
        button.setBackground(bg);
        button.setForeground(fg);
        button.setBorder(createButtonBorder(borderColor, padding));
    }

    private static Color pressedColorFor(ButtonStyle style) {
        return switch (style) {
            case PRIMARY -> BTN_PRIMARY_PRESSED;
            case DANGER -> BTN_DANGER_PRESSED;
            case SECONDARY -> BTN_SECONDARY_PRESSED;
        };
    }

    private static Border createButtonBorder(Color borderColor, Insets padding) {
        return BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(borderColor, 1),
                BorderFactory.createEmptyBorder(padding.top, padding.left, padding.bottom, padding.right));
    }

    private static final class ButtonEnabledListener implements PropertyChangeListener {
        @Override
        public void propertyChange(PropertyChangeEvent evt) {
            if (evt.getSource() instanceof JButton button) {
                Object styleObj = button.getClientProperty(PROP_BUTTON_STYLE);
                Object paddingObj = button.getClientProperty(PROP_BUTTON_PADDING);
                if (styleObj instanceof ButtonStyle style) {
                    Insets padding = paddingObj instanceof Insets insets ? insets : DEFAULT_BUTTON_PADDING;
                    applyButtonStateColors(button, style, padding);
                }
            }
        }
    }

    /**
     * Styles a {@link JTabbedPane} with flat, high-contrast dark tabs so tab labels remain readable
     * on Windows under MetalLookAndFeel.
     */
    public static void styleTabbedPane(JTabbedPane tabbedPane) {
        if (tabbedPane == null) {
            return;
        }
        tabbedPane.setUI(new FlatTabbedPaneUI());
        tabbedPane.setOpaque(true);
        tabbedPane.setBackground(BG_PANEL);
        tabbedPane.setForeground(TEXT_PRIMARY);
        tabbedPane.setFont(UI_FONT_BOLD);
        tabbedPane.setFocusable(false);
    }

    /**
     * Styles a {@link JCheckBox} for readable dark-theme text on Windows.
     */
    public static void styleCheckBox(JCheckBox checkBox, Color background) {
        if (checkBox == null) {
            return;
        }
        checkBox.setOpaque(true);
        checkBox.setBackground(background != null ? background : BG_PANEL);
        checkBox.setForeground(TEXT_PRIMARY);
        checkBox.setFont(UI_FONT);
        checkBox.setFocusPainted(false);
    }

    /**
     * Styles a {@link JProgressBar} for readable high-contrast dark-theme progress display.
     */
    public static void styleProgressBar(JProgressBar bar) {
        if (bar == null) {
            return;
        }
        bar.setOpaque(true);
        bar.setBackground(BG_PRIMARY);
        bar.setForeground(ACCENT);
        bar.setBorder(BorderFactory.createLineBorder(BORDER, 1));
        bar.setFont(UI_FONT);
        bar.setStringPainted(true);
    }

    private static final class FlatButtonUI extends MetalButtonUI {
        private final Color selectColor;
        private final Color disabledTextColor;

        FlatButtonUI(Color selectColor, Color disabledTextColor) {
            this.selectColor = selectColor;
            this.disabledTextColor = disabledTextColor;
        }

        @Override
        public void update(Graphics g, JComponent c) {
            if (c instanceof AbstractButton button && c.isOpaque() && button.isContentAreaFilled()) {
                g.setColor(c.getBackground());
                g.fillRect(0, 0, c.getWidth(), c.getHeight());
            }
            paint(g, c);
        }

        @Override
        protected Color getSelectColor() {
            return selectColor;
        }

        @Override
        protected Color getDisabledTextColor() {
            return disabledTextColor;
        }
    }

    private static final class FlatTabbedPaneUI extends BasicTabbedPaneUI {

        @Override
        protected void installDefaults() {
            super.installDefaults();
            tabAreaInsets = new Insets(4, 4, 0, 4);
            selectedTabPadInsets = new Insets(2, 2, 2, 2);
            tabInsets = new Insets(6, 14, 6, 14);
            contentBorderInsets = new Insets(1, 1, 1, 1);
            highlight = BORDER;
            lightHighlight = BORDER;
            shadow = BORDER;
            darkShadow = BORDER;
            focus = ACCENT;
        }

        @Override
        protected void paintTabArea(Graphics g, int tabPlacement, int selectedIndex) {
            g.setColor(BG_PANEL);
            g.fillRect(0, 0, tabPane.getWidth(), tabPane.getHeight());
            super.paintTabArea(g, tabPlacement, selectedIndex);
        }

        @Override
        protected void paintTabBackground(
                Graphics g, int tabPlacement, int tabIndex, int x, int y, int w, int h, boolean isSelected) {
            g.setColor(isSelected ? BG_SURFACE : BG_PRIMARY);
            g.fillRect(x, y, w, h);
            if (isSelected) {
                g.setColor(ACCENT);
                g.fillRect(x, y, w, 2);
            }
        }

        @Override
        protected void paintTabBorder(
                Graphics g, int tabPlacement, int tabIndex, int x, int y, int w, int h, boolean isSelected) {
            g.setColor(isSelected ? ACCENT : BORDER);
            g.drawRect(x, y, w - 1, h - 1);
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
            g.setFont(font);
            boolean enabled = tabPane.isEnabled() && tabPane.isEnabledAt(tabIndex);
            Color fg = !enabled ? BTN_DISABLED_FG : (isSelected ? Color.WHITE : BTN_SECONDARY_FG);
            g.setColor(fg);
            g.drawString(title, textRect.x, textRect.y + metrics.getAscent());
        }

        @Override
        protected void paintFocusIndicator(
                Graphics g, int tabPlacement, Rectangle[] rects, int tabIndex,
                Rectangle iconRect, Rectangle textRect, boolean isSelected) {
            // Flat dark tabs use the top accent bar rather than a dashed focus rectangle.
        }

        @Override
        protected void paintContentBorder(Graphics g, int tabPlacement, int selectedIndex) {
            int width = tabPane.getWidth();
            int height = tabPane.getHeight();
            Insets insets = tabPane.getInsets();
            int x = insets.left;
            int y = insets.top;
            int w = width - insets.right - insets.left;
            int h = height - insets.top - insets.bottom;
            if (tabPlacement == JTabbedPane.TOP && tabPane.getTabCount() > 0) {
                int tabAreaH = calculateTabAreaHeight(tabPlacement, runCount, maxTabHeight);
                y += tabAreaH - 1;
                h -= (tabAreaH - 1);
            }
            g.setColor(BORDER);
            g.drawRect(x, y, Math.max(0, w - 1), Math.max(0, h - 1));
        }
    }
}
