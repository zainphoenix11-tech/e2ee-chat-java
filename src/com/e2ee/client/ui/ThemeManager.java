package com.e2ee.client.ui;

import javax.swing.SwingUtilities;
import java.awt.Window;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Central live theme and UI preference coordinator with listener notification, open-window
 * restyling, and local persistence of {@code ui-theme.properties} under
 * {@code %USERPROFILE%\.e2ee-chat\}.
 */
public final class ThemeManager {

    private static final String THEME_KEY = "theme";
    private static final String COMPACT_TOOLBAR_KEY = "compactToolbar";
    private static final String SHOW_E2EE_BANNER_KEY = "showE2eeBanner";

    private static final List<Consumer<ThemePalette>> LISTENERS = new CopyOnWriteArrayList<>();
    private static final List<Runnable> UI_PREF_LISTENERS = new CopyOnWriteArrayList<>();

    private static volatile ThemePalette currentTheme;
    private static volatile boolean compactToolbar;
    private static volatile boolean showE2eeBanner;

    static {
        PersistedPrefs prefs = loadPersistedPrefs();
        currentTheme = prefs.theme();
        compactToolbar = prefs.compactToolbar();
        showE2eeBanner = prefs.showE2eeBanner();
    }

    private record PersistedPrefs(ThemePalette theme, boolean compactToolbar, boolean showE2eeBanner) {
    }

    private ThemeManager() {
    }

    public static ThemePalette current() {
        return currentTheme;
    }

    public static boolean isCompactToolbar() {
        return compactToolbar;
    }

    public static boolean isShowE2eeBanner() {
        return showE2eeBanner;
    }

    public static Path propertiesPath() {
        return Path.of(System.getProperty("user.home"), ".e2ee-chat", "ui-theme.properties");
    }

    public static void setTheme(ThemePalette palette) {
        if (palette == null) {
            return;
        }
        boolean changed = currentTheme != palette;
        currentTheme = palette;
        persistPreferences();

        Runnable applyTask = () -> {
            DarkTheme.apply();
            if (changed) {
                for (Consumer<ThemePalette> listener : LISTENERS) {
                    try {
                        listener.accept(palette);
                    } catch (RuntimeException ignored) {
                        // Do not allow one UI listener failure to break other windows.
                    }
                }
            }
            for (Window window : Window.getWindows()) {
                if (window.isDisplayable()) {
                    ModernUi.refreshWindowColors(window, palette);
                    window.revalidate();
                    window.repaint();
                }
            }
        };

        if (SwingUtilities.isEventDispatchThread()) {
            applyTask.run();
        } else {
            SwingUtilities.invokeLater(applyTask);
        }
    }

    public static void setCompactToolbar(boolean compact) {
        boolean changed = compactToolbar != compact;
        compactToolbar = compact;
        persistPreferences();
        if (changed) {
            notifyUiPrefListeners();
        }
    }

    public static void setShowE2eeBanner(boolean show) {
        boolean changed = showE2eeBanner != show;
        showE2eeBanner = show;
        persistPreferences();
        if (changed) {
            notifyUiPrefListeners();
        }
    }

    /**
     * Registers a listener invoked whenever the active theme changes, returning a handle that
     * unregisters the listener on close/dispose.
     */
    public static Runnable onThemeChanged(Consumer<ThemePalette> listener) {
        Objects.requireNonNull(listener, "listener");
        LISTENERS.add(listener);
        return () -> LISTENERS.remove(listener);
    }

    /**
     * Registers a listener invoked whenever UI layout preferences (compact toolbar, E2EE banner
     * visibility) change, returning a handle that unregisters the listener on close/dispose.
     */
    public static Runnable onUiPreferencesChanged(Runnable listener) {
        Objects.requireNonNull(listener, "listener");
        UI_PREF_LISTENERS.add(listener);
        return () -> UI_PREF_LISTENERS.remove(listener);
    }

    private static void notifyUiPrefListeners() {
        Runnable task = () -> {
            for (Runnable listener : UI_PREF_LISTENERS) {
                try {
                    listener.run();
                } catch (RuntimeException ignored) {
                    // Do not allow one UI listener failure to break other windows.
                }
            }
        };
        if (SwingUtilities.isEventDispatchThread()) {
            task.run();
        } else {
            SwingUtilities.invokeLater(task);
        }
    }

    private static PersistedPrefs loadPersistedPrefs() {
        Path path = propertiesPath();
        if (!Files.isRegularFile(path)) {
            return new PersistedPrefs(ThemePalette.AURORA_GLASS_INDIGO, true, false);
        }
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(path)) {
            props.load(in);
            return new PersistedPrefs(
                    ThemePalette.fromKey(props.getProperty(THEME_KEY)),
                    parseBoolean(props.getProperty(COMPACT_TOOLBAR_KEY), true),
                    parseBoolean(props.getProperty(SHOW_E2EE_BANNER_KEY), false));
        } catch (IOException ex) {
            return new PersistedPrefs(ThemePalette.AURORA_GLASS_INDIGO, true, false);
        }
    }

    private static boolean parseBoolean(String raw, boolean defaultValue) {
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        return Boolean.parseBoolean(raw.trim());
    }

    private static void persistPreferences() {
        Path path = propertiesPath();
        Properties props = new Properties();
        props.setProperty(THEME_KEY, currentTheme.name());
        props.setProperty(COMPACT_TOOLBAR_KEY, Boolean.toString(compactToolbar));
        props.setProperty(SHOW_E2EE_BANNER_KEY, Boolean.toString(showE2eeBanner));
        try {
            Path parent = path.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            try (OutputStream out = Files.newOutputStream(path)) {
                props.store(out, "E2EE Chat UI Theme Preference");
            }
        } catch (IOException ignored) {
            // Persistence is best-effort; live theme switch still succeeds in memory.
        }
    }
}
