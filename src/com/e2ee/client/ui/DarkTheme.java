package com.e2ee.client.ui;

import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JProgressBar;
import javax.swing.JTabbedPane;
import javax.swing.UIManager;
import javax.swing.border.LineBorder;
import javax.swing.plaf.BorderUIResource;
import javax.swing.plaf.ColorUIResource;
import javax.swing.plaf.metal.DefaultMetalTheme;
import javax.swing.plaf.metal.MetalLookAndFeel;
import java.awt.Color;
import java.awt.Font;
import java.awt.Insets;

/**
 * Theme bridge and backward-compatible styling facade backed dynamically by
 * {@link ThemeManager#current()}.
 */
public final class DarkTheme {

    public enum ButtonStyle {
        PRIMARY,
        SECONDARY,
        DANGER
    }

    private static final ThemePalette INITIAL = ThemeManager.current();

    public static final Color BG_PRIMARY = INITIAL.canvasBg;
    public static final Color BG_PANEL = INITIAL.sidebarBg;
    public static final Color BG_SURFACE = INITIAL.surfaceBg;
    public static final Color BORDER = INITIAL.border;
    public static final Color TEXT_PRIMARY = INITIAL.textPrimary;
    public static final Color TEXT_MUTED = INITIAL.textMuted;
    public static final Color ACCENT = INITIAL.accentHighlight;
    public static final Color SUCCESS_BG = INITIAL.verifiedBg;
    public static final Color SUCCESS_FG = INITIAL.verifiedFg;
    public static final Color WARNING_BG = INITIAL.warningBg;
    public static final Color WARNING_FG = INITIAL.warningFg;
    public static final Color DANGER_BG = INITIAL.dangerBg;
    public static final Color DANGER_FG = INITIAL.dangerFg;
    public static final Color DANGER = INITIAL.dangerColor;

    public static final Color BTN_PRIMARY_BG = INITIAL.primaryStart;
    public static final Color BTN_PRIMARY_FG = INITIAL.btnPrimaryFg;
    public static final Color BTN_PRIMARY_BORDER = INITIAL.primaryStart;
    public static final Color BTN_PRIMARY_PRESSED = INITIAL.primaryPressed;
    public static final Color BTN_PRIMARY_DISABLED_BG = INITIAL.btnPrimaryDisabledBg;
    public static final Color BTN_PRIMARY_DISABLED_BORDER = INITIAL.btnPrimaryDisabledBorder;

    public static final Color BTN_SECONDARY_BG = INITIAL.btnSecondaryBg;
    public static final Color BTN_SECONDARY_FG = INITIAL.btnSecondaryFg;
    public static final Color BTN_SECONDARY_BORDER = INITIAL.btnSecondaryBorder;
    public static final Color BTN_SECONDARY_PRESSED = INITIAL.btnSecondaryPressed;
    public static final Color BTN_SECONDARY_DISABLED_BG = INITIAL.btnSecondaryDisabledBg;
    public static final Color BTN_SECONDARY_DISABLED_BORDER = INITIAL.btnSecondaryDisabledBorder;

    public static final Color BTN_DANGER_BG = INITIAL.btnDangerBg;
    public static final Color BTN_DANGER_FG = INITIAL.btnDangerFg;
    public static final Color BTN_DANGER_BORDER = INITIAL.btnDangerBorder;
    public static final Color BTN_DANGER_PRESSED = INITIAL.btnDangerPressed;
    public static final Color BTN_DANGER_DISABLED_BG = INITIAL.btnDangerDisabledBg;
    public static final Color BTN_DANGER_DISABLED_BORDER = INITIAL.btnDangerDisabledBorder;

    public static final Color BTN_DISABLED_FG = INITIAL.btnDisabledFg;

    public static final Font UI_FONT = new Font(Font.SANS_SERIF, Font.PLAIN, 13);
    public static final Font UI_FONT_BOLD = new Font(Font.SANS_SERIF, Font.BOLD, 13);
    public static final Font MONO_FONT = new Font(Font.MONOSPACED, Font.PLAIN, 13);

    private DarkTheme() {
    }

    public static ThemePalette palette() {
        return ThemeManager.current();
    }

    public static void apply() {
        String crossPlatformLaf = UIManager.getCrossPlatformLookAndFeelClassName();
        if (!crossPlatformLaf.equals(UIManager.getLookAndFeel() != null
                ? UIManager.getLookAndFeel().getClass().getName()
                : "")) {
            try {
                if (MetalLookAndFeel.class.getName().equals(crossPlatformLaf)) {
                    MetalLookAndFeel.setCurrentTheme(new DefaultMetalTheme());
                }
                UIManager.setLookAndFeel(crossPlatformLaf);
            } catch (Exception ignored) {
                // Keep existing LookAndFeel if installation fails.
            }
        }

        ThemePalette p = ThemeManager.current();
        ColorUIResource bgPrimary = new ColorUIResource(p.canvasBg);
        ColorUIResource bgPanel = new ColorUIResource(p.sidebarBg);
        ColorUIResource bgSurface = new ColorUIResource(p.surfaceBg);
        ColorUIResource bgInput = new ColorUIResource(p.inputBg);
        ColorUIResource fgPrimary = new ColorUIResource(p.textPrimary);
        ColorUIResource fgMuted = new ColorUIResource(p.textMuted);
        ColorUIResource accent = new ColorUIResource(p.primaryStart);
        ColorUIResource selFg = new ColorUIResource(p.selectionForeground());

        UIManager.put("control", bgPanel);
        UIManager.put("Panel.background", bgPanel);
        UIManager.put("Panel.foreground", fgPrimary);
        UIManager.put("OptionPane.background", bgPanel);
        UIManager.put("OptionPane.messageForeground", fgPrimary);
        UIManager.put("OptionPane.foreground", fgPrimary);
        UIManager.put("Label.foreground", fgPrimary);
        UIManager.put("Label.font", UI_FONT);

        UIManager.put("TextField.background", bgInput);
        UIManager.put("TextField.foreground", fgPrimary);
        UIManager.put("TextField.caretForeground", fgPrimary);
        UIManager.put("TextField.selectionBackground", accent);
        UIManager.put("TextField.selectionForeground", selFg);
        UIManager.put("TextField.border", new BorderUIResource(new LineBorder(p.border, 1)));
        UIManager.put("TextField.font", UI_FONT);

        UIManager.put("PasswordField.background", bgInput);
        UIManager.put("PasswordField.foreground", fgPrimary);
        UIManager.put("PasswordField.caretForeground", fgPrimary);
        UIManager.put("PasswordField.selectionBackground", accent);
        UIManager.put("PasswordField.selectionForeground", selFg);
        UIManager.put("PasswordField.border", new BorderUIResource(new LineBorder(p.border, 1)));
        UIManager.put("PasswordField.font", UI_FONT);

        UIManager.put("TextArea.background", bgInput);
        UIManager.put("TextArea.foreground", fgPrimary);
        UIManager.put("TextArea.caretForeground", fgPrimary);
        UIManager.put("TextArea.selectionBackground", accent);
        UIManager.put("TextArea.selectionForeground", selFg);
        UIManager.put("TextArea.font", MONO_FONT);

        UIManager.put("TextPane.background", bgPrimary);
        UIManager.put("TextPane.foreground", fgPrimary);
        UIManager.put("TextPane.caretForeground", fgPrimary);
        UIManager.put("TextPane.selectionBackground", accent);
        UIManager.put("TextPane.selectionForeground", selFg);

        UIManager.put("ComboBox.background", bgInput);
        UIManager.put("ComboBox.foreground", fgPrimary);
        UIManager.put("ComboBox.selectionBackground", accent);
        UIManager.put("ComboBox.selectionForeground", selFg);
        UIManager.put("ComboBox.font", UI_FONT);

        UIManager.put("List.background", bgSurface);
        UIManager.put("List.foreground", fgPrimary);
        UIManager.put("List.selectionBackground", accent);
        UIManager.put("List.selectionForeground", selFg);
        UIManager.put("List.font", UI_FONT);

        UIManager.put("ScrollPane.background", bgPanel);
        UIManager.put("ScrollPane.border", new BorderUIResource(new LineBorder(p.border, 1)));
        UIManager.put("Viewport.background", bgPrimary);

        UIManager.put("Button.background", new ColorUIResource(p.btnSecondaryBg));
        UIManager.put("Button.foreground", new ColorUIResource(p.btnSecondaryFg));
        UIManager.put("Button.select", new ColorUIResource(p.btnSecondaryPressed));
        UIManager.put("Button.focus", accent);
        UIManager.put("Button.disabledText", new ColorUIResource(p.btnDisabledFg));
        UIManager.put("Button.font", UI_FONT_BOLD);

        UIManager.put("CheckBox.background", bgPanel);
        UIManager.put("CheckBox.foreground", fgPrimary);
        UIManager.put("CheckBox.font", UI_FONT);

        UIManager.put("Table.background", bgPrimary);
        UIManager.put("Table.foreground", fgPrimary);
        UIManager.put("Table.gridColor", new ColorUIResource(p.border));
        UIManager.put("Table.selectionBackground", accent);
        UIManager.put("Table.selectionForeground", selFg);
        UIManager.put("TableHeader.background", bgSurface);
        UIManager.put("TableHeader.foreground", fgPrimary);

        UIManager.put("ToolTip.background", bgSurface);
        UIManager.put("ToolTip.foreground", fgPrimary);
        UIManager.put("ToolTip.border", new BorderUIResource(new LineBorder(p.border, 1)));

        UIManager.put("TabbedPane.background", bgPanel);
        UIManager.put("TabbedPane.foreground", fgPrimary);
        UIManager.put("TabbedPane.selected", bgSurface);
        UIManager.put("TabbedPane.contentAreaColor", bgPanel);
        UIManager.put("TabbedPane.tabAreaBackground", bgPanel);
        UIManager.put("TabbedPane.unselectedBackground", bgPrimary);
        UIManager.put("TabbedPane.font", UI_FONT_BOLD);

        UIManager.put("ProgressBar.background", bgPrimary);
        UIManager.put("ProgressBar.foreground", accent);
        UIManager.put("ProgressBar.selectionBackground", fgPrimary);
        UIManager.put("ProgressBar.selectionForeground", selFg);
        UIManager.put("ProgressBar.border", new BorderUIResource(new LineBorder(p.border, 1)));
        UIManager.put("ProgressBar.font", UI_FONT);

        UIManager.put("SplitPane.background", bgPanel);
        UIManager.put("SplitPaneDivider.border", new BorderUIResource(new LineBorder(p.border, 0)));
        UIManager.put("Spinner.background", bgInput);
        UIManager.put("Spinner.foreground", fgPrimary);
        UIManager.put("Label.disabledForeground", fgMuted);
    }

    public static void styleButton(JButton button, ButtonStyle style) {
        ModernUi.styleButton(button, style, ModernUi.DEFAULT_BUTTON_PADDING);
    }

    public static void styleButton(JButton button, ButtonStyle style, Insets padding) {
        ModernUi.styleButton(button, style, padding);
    }

    public static void styleTabbedPane(JTabbedPane tabbedPane) {
        ModernUi.styleTabbedPane(tabbedPane);
    }

    public static void styleCheckBox(JCheckBox checkBox, Color background) {
        ModernUi.styleCheckBox(checkBox, background);
    }

    public static void styleProgressBar(JProgressBar bar) {
        ModernUi.styleProgressBar(bar);
    }
}
