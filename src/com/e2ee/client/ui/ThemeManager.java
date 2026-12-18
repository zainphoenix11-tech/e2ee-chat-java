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
 * Central live theme coordinator with listener notification, open-window restyling, and local
 * persistence of {@code ui-theme.properties} under {@code %USERPROFILE%\.e2ee-chat\}.
 */
public final class ThemeManager {

    private static final String THEME_KEY = "theme";
    private static final List<Consumer<ThemePalette>> LISTENERS = new CopyOnWriteArrayList<>();
    private static volatile ThemePalette currentTheme = loadPersistedTheme();

    private ThemeManager() {
    }

    public static ThemePalette current() {
        return currentTheme;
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
        persistTheme(palette);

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

    /**
     * Registers a listener invoked whenever the active theme changes, returning a handle that
     * unregisters the listener on close/dispose.
     */
    public static Runnable onThemeChanged(Consumer<ThemePalette> listener) {
        Objects.requireNonNull(listener, "listener");
        LISTENERS.add(listener);
        return () -> LISTENERS.remove(listener);
    }

    private static ThemePalette loadPersistedTheme() {
        Path path = propertiesPath();
        if (!Files.isRegularFile(path)) {
            return ThemePalette.AURORA_GLASS_INDIGO;
        }
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(path)) {
            props.load(in);
            return ThemePalette.fromKey(props.getProperty(THEME_KEY));
        } catch (IOException ex) {
            return ThemePalette.AURORA_GLASS_INDIGO;
        }
    }

    private static void persistTheme(ThemePalette palette) {
        Path path = propertiesPath();
        Properties props = new Properties();
        props.setProperty(THEME_KEY, palette.name());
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
