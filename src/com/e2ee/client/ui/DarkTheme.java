package com.e2ee.client.ui;

import javax.swing.UIManager;
import javax.swing.border.LineBorder;
import javax.swing.plaf.ColorUIResource;
import java.awt.Color;
import java.awt.Font;

/**
 * Manual dark-theme palette configured via {@link UIManager} colors.
 * Avoids third-party LookAndFeel JARs and avoids emojis for consistent Swing rendering.
 */
public final class DarkTheme {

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

    public static final Font UI_FONT = new Font(Font.SANS_SERIF, Font.PLAIN, 13);
    public static final Font UI_FONT_BOLD = new Font(Font.SANS_SERIF, Font.BOLD, 13);
    public static final Font MONO_FONT = new Font(Font.MONOSPACED, Font.PLAIN, 13);

    private DarkTheme() {
    }

    public static void apply() {
        ColorUIResource bgPrimary = new ColorUIResource(BG_PRIMARY);
        ColorUIResource bgPanel = new ColorUIResource(BG_PANEL);
        ColorUIResource bgSurface = new ColorUIResource(BG_SURFACE);
        ColorUIResource fgPrimary = new ColorUIResource(TEXT_PRIMARY);
        ColorUIResource fgMuted = new ColorUIResource(TEXT_MUTED);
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

        UIManager.put("List.background", bgSurface);
        UIManager.put("List.foreground", fgPrimary);
        UIManager.put("List.selectionBackground", accent);
        UIManager.put("List.selectionForeground", fgPrimary);
        UIManager.put("List.font", UI_FONT);

        UIManager.put("ScrollPane.background", bgPanel);
        UIManager.put("ScrollPane.border", new LineBorder(BORDER, 1));
        UIManager.put("Viewport.background", bgPrimary);

        UIManager.put("Button.background", bgSurface);
        UIManager.put("Button.foreground", fgPrimary);
        UIManager.put("Button.select", accent);
        UIManager.put("Button.focus", accent);
        UIManager.put("Button.disabledText", fgMuted);
        UIManager.put("Button.font", UI_FONT_BOLD);
    }
}
