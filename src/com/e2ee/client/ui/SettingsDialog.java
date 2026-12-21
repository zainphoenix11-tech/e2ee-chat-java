package com.e2ee.client.ui;

import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.AuthCrypto;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextArea;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Account, appearance, and privacy settings dialog:
 * <ul>
 *   <li>Live 4-theme selector (persisted locally to {@code ui-theme.properties}).</li>
 *   <li>Traffic padding toggle (fixed 8192-byte envelopes, splitting, and idle dummy traffic).</li>
 *   <li>Local duress (panic wipe) password configuration against the encrypted vault.</li>
 * </ul>
 */
public final class SettingsDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    @FunctionalInterface
    public interface DuressSaver {
        void save(char[] currentPassword, char[] duressPassword) throws Exception;
    }

    @FunctionalInterface
    public interface TrafficSettingsSaver {
        void save(AccountStorage.TrafficPaddingSettings settings) throws Exception;
    }

    private record IntervalChoice(long ms, String label) {
        @Override
        public String toString() {
            return label;
        }
    }

    private static final IntervalChoice[] INTERVAL_CHOICES = {
        new IntervalChoice(2_000L, "2 seconds"),
        new IntervalChoice(3_000L, "3 seconds"),
        new IntervalChoice(5_000L, "5 seconds"),
        new IntervalChoice(10_000L, "10 seconds")
    };

    private final DuressSaver saver;
    private final TrafficSettingsSaver trafficSaver;
    private final boolean duressAvailable;

    private final ModernUi.ThemeSelector themeSelector = new ModernUi.ThemeSelector(false);
    private final JCheckBox showToolbarButtonsCheckBox =
            new JCheckBox("Show toolbar buttons on screen");
    private final JCheckBox showE2eeBannerCheckBox =
            new JCheckBox("Show E2EE status bar");
    private JLabel themeTitle;
    private JLabel themeLabel;
    private JLabel themeHint;
    private boolean syncingUiPrefs;

    private final JCheckBox paddingCheckBox =
            new JCheckBox("Pad all envelopes to 8192 bytes (split larger payloads)");
    private final JCheckBox dummyCheckBox =
            new JCheckBox("Send encrypted dummy frames when idle");
    private final JComboBox<IntervalChoice> intervalCombo = new JComboBox<>(INTERVAL_CHOICES);
    private final JButton applyTrafficButton = new JButton("Apply Traffic Settings");
    private final JLabel trafficStatusLabel = new JLabel(" ");
    private JLabel trafficTitle;
    private JLabel intervalLabel;
    private JLabel trafficHint;

    private final JPasswordField currentPasswordField = new JPasswordField(20);
    private final JPasswordField duressPasswordField = new JPasswordField(20);
    private final JPasswordField confirmDuressField = new JPasswordField(20);
    private final JLabel statusLabel = new JLabel(" ");
    private final JButton saveButton = new JButton("Save Duress Password");
    private final JButton closeButton = new JButton("Close");
    private JLabel duressTitle;
    private JTextArea duressInfoArea;
    private final List<JLabel> duressRowLabels = new ArrayList<>();
    private JPanel rootPanel;
    private Runnable themeUnsub;
    private Runnable uiPrefsUnsub;

    public SettingsDialog(JFrame owner, String username, AccountStorage accountStorage) {
        this(
                owner,
                username,
                (currentPw, duressPw) -> {
                    if (accountStorage == null) {
                        throw new IllegalStateException("Current normal password is incorrect.");
                    }
                    accountStorage.saveDuressPassword(currentPw, duressPw);
                },
                accountStorage != null,
                AccountStorage.TrafficPaddingSettings.defaults(),
                null);
    }

    public SettingsDialog(JFrame owner, String username, DuressSaver saver) {
        this(
                owner,
                username,
                saver,
                true,
                AccountStorage.TrafficPaddingSettings.defaults(),
                null);
    }

    public SettingsDialog(
            JFrame owner,
            String username,
            DuressSaver saver,
            boolean duressAvailable,
            AccountStorage.TrafficPaddingSettings currentTraffic,
            TrafficSettingsSaver trafficSaver) {
        super(owner, "Settings (" + username + ")", true);
        this.saver = saver;
        this.duressAvailable = duressAvailable;
        this.trafficSaver = trafficSaver;
        AccountStorage.TrafficPaddingSettings initial = currentTraffic != null
                ? currentTraffic
                : AccountStorage.TrafficPaddingSettings.defaults();
        paddingCheckBox.setSelected(initial.paddingEnabled());
        dummyCheckBox.setSelected(initial.dummyEnabled());
        selectInterval(initial.dummyIntervalMs());

        setMinimumSize(new Dimension(580, 625));
        setResizable(false);
        buildUi();
        syncUiPrefCheckBoxes();
        applyTheme(ThemeManager.current());
        themeUnsub = ThemeManager.onThemeChanged(this::applyTheme);
        uiPrefsUnsub = ThemeManager.onUiPreferencesChanged(this::syncUiPrefCheckBoxes);
        pack();
        setLocationRelativeTo(owner);
    }

    @Override
    public void dispose() {
        if (themeUnsub != null) {
            themeUnsub.run();
            themeUnsub = null;
        }
        if (uiPrefsUnsub != null) {
            uiPrefsUnsub.run();
            uiPrefsUnsub = null;
        }
        super.dispose();
    }

    private void selectInterval(long intervalMs) {
        int bestIdx = 1;
        long bestDiff = Long.MAX_VALUE;
        for (int i = 0; i < INTERVAL_CHOICES.length; i++) {
            long diff = Math.abs(INTERVAL_CHOICES[i].ms() - intervalMs);
            if (diff < bestDiff) {
                bestDiff = diff;
                bestIdx = i;
            }
        }
        intervalCombo.setSelectedIndex(bestIdx);
    }

    private void buildUi() {
        rootPanel = new JPanel(new BorderLayout(10, 12));
        rootPanel.setBorder(BorderFactory.createEmptyBorder(16, 18, 16, 18));

        JPanel sections = new JPanel();
        sections.setLayout(new BoxLayout(sections, BoxLayout.Y_AXIS));
        sections.setOpaque(false);
        sections.add(buildAppearanceSection());
        sections.add(Box.createVerticalStrut(10));
        sections.add(buildTrafficSection());
        sections.add(Box.createVerticalStrut(10));
        sections.add(buildDuressSection());
        rootPanel.add(sections, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setOpaque(false);
        ModernUi.styleButton(closeButton, DarkTheme.ButtonStyle.SECONDARY);
        closeButton.addActionListener(e -> dispose());
        footer.add(closeButton);
        rootPanel.add(footer, BorderLayout.SOUTH);

        setContentPane(rootPanel);
    }

    private JPanel buildAppearanceSection() {
        ModernUi.ModernCardPanel panel = new ModernUi.ModernCardPanel(14, true);
        panel.setLayout(new BorderLayout(8, 8));
        panel.setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));

        themeTitle = new JLabel("UI & Appearance");
        themeTitle.setFont(DarkTheme.UI_FONT_BOLD);
        panel.add(themeTitle, BorderLayout.NORTH);

        JPanel body = new JPanel(new GridBagLayout());
        body.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(2, 0, 2, 0);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        themeLabel = new JLabel("Color theme:");
        themeLabel.setFont(DarkTheme.UI_FONT);
        body.add(themeLabel, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.insets = new Insets(2, 10, 2, 0);
        body.add(themeSelector, gbc);

        ModernUi.styleCheckBox(showToolbarButtonsCheckBox, null);
        showToolbarButtonsCheckBox.addActionListener(e -> {
            if (!syncingUiPrefs) {
                ThemeManager.setCompactToolbar(!showToolbarButtonsCheckBox.isSelected());
            }
        });
        ModernUi.styleCheckBox(showE2eeBannerCheckBox, null);
        showE2eeBannerCheckBox.addActionListener(e -> {
            if (!syncingUiPrefs) {
                ThemeManager.setShowE2eeBanner(showE2eeBannerCheckBox.isSelected());
            }
        });

        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.gridwidth = 2;
        gbc.insets = new Insets(6, 0, 2, 0);
        body.add(showToolbarButtonsCheckBox, gbc);

        gbc.gridy = 2;
        gbc.insets = new Insets(2, 0, 2, 0);
        body.add(showE2eeBannerCheckBox, gbc);

        gbc.gridy = 3;
        gbc.insets = new Insets(4, 0, 0, 0);
        themeHint = new JLabel(
                "Switches all open windows, bubbles, code highlighting, and scrollbars immediately.");
        themeHint.setFont(DarkTheme.UI_FONT.deriveFont(11.5f));
        body.add(themeHint, gbc);

        panel.add(body, BorderLayout.CENTER);
        return panel;
    }

    private void syncUiPrefCheckBoxes() {
        syncingUiPrefs = true;
        try {
            showToolbarButtonsCheckBox.setSelected(!ThemeManager.isCompactToolbar());
            showE2eeBannerCheckBox.setSelected(ThemeManager.isShowE2eeBanner());
        } finally {
            syncingUiPrefs = false;
        }
    }

    private JPanel buildTrafficSection() {
        ModernUi.ModernCardPanel panel = new ModernUi.ModernCardPanel(14, true);
        panel.setLayout(new BorderLayout(8, 8));
        panel.setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));

        trafficTitle = new JLabel("Traffic Padding (Anti-Metadata Analysis)");
        trafficTitle.setFont(DarkTheme.UI_FONT_BOLD);
        panel.add(trafficTitle, BorderLayout.NORTH);

        JPanel body = new JPanel(new GridBagLayout());
        body.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(3, 0, 3, 0);

        ModernUi.styleCheckBox(showToolbarButtonsCheckBox, null);
        ModernUi.styleCheckBox(showE2eeBannerCheckBox, null);
        ModernUi.styleCheckBox(paddingCheckBox, null);
        ModernUi.styleCheckBox(dummyCheckBox, null);

        gbc.gridy = 0;
        body.add(paddingCheckBox, gbc);

        gbc.gridy = 1;
        body.add(dummyCheckBox, gbc);

        gbc.gridy = 2;
        gbc.gridwidth = 1;
        gbc.weightx = 0;
        intervalLabel = new JLabel("Idle dummy interval:");
        body.add(intervalLabel, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.insets = new Insets(3, 8, 3, 0);
        ModernUi.styleComboBox(intervalCombo);
        body.add(intervalCombo, gbc);

        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 2;
        gbc.insets = new Insets(4, 0, 0, 0);
        trafficHint = new JLabel(
                "Hides message sizes and timing; receivers drop dummy packets after ECDSA verification.");
        trafficHint.setFont(DarkTheme.UI_FONT.deriveFont(11.5f));
        body.add(trafficHint, gbc);

        panel.add(body, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new BorderLayout(8, 0));
        bottom.setOpaque(false);
        trafficStatusLabel.setFont(DarkTheme.UI_FONT);
        ModernUi.styleButton(applyTrafficButton, DarkTheme.ButtonStyle.PRIMARY);
        applyTrafficButton.addActionListener(e -> onApplyTraffic());
        bottom.add(trafficStatusLabel, BorderLayout.CENTER);
        bottom.add(applyTrafficButton, BorderLayout.EAST);
        panel.add(bottom, BorderLayout.SOUTH);

        return panel;
    }

    private JPanel buildDuressSection() {
        ModernUi.ModernCardPanel panel = new ModernUi.ModernCardPanel(14, true);
        panel.setLayout(new BorderLayout(8, 8));
        panel.setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));

        duressTitle = new JLabel("Duress Password (Panic Wipe)");
        duressTitle.setFont(DarkTheme.UI_FONT_BOLD);
        panel.add(duressTitle, BorderLayout.NORTH);

        JPanel center = new JPanel(new BorderLayout(0, 8));
        center.setOpaque(false);

        duressInfoArea = new JTextArea(duressAvailable
                ? "Configure a local duress password (minimum " + AuthCrypto.MIN_DURESS_PASSWORD_LENGTH
                        + " characters, different from your normal password). Only a salted PBKDF2 "
                        + "hash is stored locally. Entering it at login deletes this account's local "
                        + "directory and opens an offline decoy session."
                : "Duress password requires an account vault (log in with an account to configure it).");
        duressInfoArea.setEditable(false);
        duressInfoArea.setLineWrap(true);
        duressInfoArea.setWrapStyleWord(true);
        duressInfoArea.setFocusable(false);
        duressInfoArea.setFont(DarkTheme.UI_FONT.deriveFont(12f));
        center.add(duressInfoArea, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        addRow(form, gbc, 0, "Normal Password:", currentPasswordField);
        addRow(form, gbc, 1, "Duress Password:", duressPasswordField);
        addRow(form, gbc, 2, "Confirm Duress Password:", confirmDuressField);

        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 2;
        statusLabel.setFont(DarkTheme.UI_FONT);
        form.add(statusLabel, gbc);
        center.add(form, BorderLayout.CENTER);
        panel.add(center, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        bottom.setOpaque(false);
        ModernUi.styleButton(saveButton, DarkTheme.ButtonStyle.SECONDARY);
        saveButton.addActionListener(e -> onSave());
        bottom.add(saveButton);
        panel.add(bottom, BorderLayout.SOUTH);

        if (!duressAvailable) {
            currentPasswordField.setEnabled(false);
            duressPasswordField.setEnabled(false);
            confirmDuressField.setEnabled(false);
            saveButton.setEnabled(false);
        }

        return panel;
    }

    private void applyTheme(ThemePalette p) {
        if (rootPanel != null) {
            rootPanel.setBackground(p.canvasBg);
        }
        if (themeTitle != null) {
            themeTitle.setForeground(p.accentHighlight);
        }
        if (themeLabel != null) {
            themeLabel.setForeground(p.textPrimary);
        }
        if (themeHint != null) {
            themeHint.setForeground(p.textMuted);
        }
        if (trafficTitle != null) {
            trafficTitle.setForeground(p.accentHighlight);
        }
        if (intervalLabel != null) {
            intervalLabel.setForeground(p.textPrimary);
        }
        if (trafficHint != null) {
            trafficHint.setForeground(p.textMuted);
        }
        if (duressTitle != null) {
            duressTitle.setForeground(p.accentHighlight);
        }
        if (duressInfoArea != null) {
            duressInfoArea.setBackground(p.inputBg);
            duressInfoArea.setForeground(p.textMuted);
            duressInfoArea.setBorder(new ModernUi.RoundedInputBorder(new Insets(8, 10, 8, 10), 10, null));
        }
        for (JLabel lbl : duressRowLabels) {
            lbl.setForeground(p.textPrimary);
        }
        ModernUi.styleCheckBox(showToolbarButtonsCheckBox, null);
        ModernUi.styleCheckBox(showE2eeBannerCheckBox, null);
        ModernUi.styleCheckBox(paddingCheckBox, null);
        ModernUi.styleCheckBox(dummyCheckBox, null);
        ModernUi.styleComboBox(intervalCombo);
        ModernUi.styleTextInput(currentPasswordField);
        ModernUi.styleTextInput(duressPasswordField);
        ModernUi.styleTextInput(confirmDuressField);
        trafficStatusLabel.setForeground(p.textMuted);
        statusLabel.setForeground(p.textMuted);
        repaint();
    }

    private void onApplyTraffic() {
        IntervalChoice selected = (IntervalChoice) intervalCombo.getSelectedItem();
        long intervalMs = selected != null ? selected.ms() : 3_000L;
        AccountStorage.TrafficPaddingSettings settings = new AccountStorage.TrafficPaddingSettings(
                paddingCheckBox.isSelected(),
                dummyCheckBox.isSelected(),
                intervalMs);
        ThemePalette p = ThemeManager.current();
        if (trafficSaver == null) {
            trafficStatusLabel.setForeground(p.verifiedFg);
            trafficStatusLabel.setText("Applied.");
            return;
        }
        try {
            trafficSaver.save(settings);
            trafficStatusLabel.setForeground(p.verifiedFg);
            trafficStatusLabel.setText(
                    "Saved: padding=" + (settings.paddingEnabled() ? "ON" : "OFF")
                            + ", dummy=" + (settings.dummyEnabled() ? "ON" : "OFF") + ".");
        } catch (Exception ex) {
            trafficStatusLabel.setForeground(p.dangerFg);
            trafficStatusLabel.setText(ex.getMessage());
        }
    }

    private void addRow(
            JPanel panel, GridBagConstraints gbc, int row, String label, JPasswordField field) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.weightx = 0;
        JLabel lbl = new JLabel(label);
        duressRowLabels.add(lbl);
        panel.add(lbl, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        ModernUi.styleTextInput(field);
        panel.add(field, gbc);
    }

    private void onSave() {
        char[] currentPw = currentPasswordField.getPassword();
        char[] duressPw = duressPasswordField.getPassword();
        char[] confirmPw = confirmDuressField.getPassword();

        if (currentPw.length == 0) {
            zero(currentPw, duressPw, confirmPw);
            setStatus("Enter your current normal password first.", true);
            return;
        }
        if (duressPw.length < AuthCrypto.MIN_DURESS_PASSWORD_LENGTH) {
            zero(currentPw, duressPw, confirmPw);
            setStatus("Duress password must be at least "
                    + AuthCrypto.MIN_DURESS_PASSWORD_LENGTH + " characters.", true);
            return;
        }
        if (Arrays.equals(currentPw, duressPw)) {
            zero(currentPw, duressPw, confirmPw);
            setStatus("Duress password must differ from your normal password.", true);
            return;
        }
        if (!Arrays.equals(duressPw, confirmPw)) {
            zero(currentPw, duressPw, confirmPw);
            setStatus("Duress passwords do not match.", true);
            return;
        }
        zero(confirmPw);

        setBusy(true, "Verifying & hashing duress password...");
        SwingWorker<Void, Void> worker = new SwingWorker<>() {
            private Exception failure;

            @Override
            protected Void doInBackground() {
                try {
                    saver.save(currentPw, duressPw);
                } catch (Exception ex) {
                    failure = ex;
                } finally {
                    zero(currentPw, duressPw);
                }
                return null;
            }

            @Override
            protected void done() {
                setBusy(false);
                if (failure != null) {
                    setStatus(failure.getMessage(), true);
                    return;
                }
                currentPasswordField.setText("");
                duressPasswordField.setText("");
                confirmDuressField.setText("");
                setStatus("Duress password saved on this device.", false);
            }
        };
        worker.execute();
    }

    private void setBusy(boolean busy, String message) {
        saveButton.setEnabled(!busy && duressAvailable);
        closeButton.setEnabled(!busy);
        currentPasswordField.setEnabled(!busy && duressAvailable);
        duressPasswordField.setEnabled(!busy && duressAvailable);
        confirmDuressField.setEnabled(!busy && duressAvailable);
        if (message != null) {
            statusLabel.setForeground(ThemeManager.current().textMuted);
            statusLabel.setText(message);
        }
    }

    private void setBusy(boolean busy) {
        setBusy(busy, null);
    }

    private void setStatus(String message, boolean error) {
        ThemePalette p = ThemeManager.current();
        statusLabel.setForeground(error ? p.dangerFg : p.verifiedFg);
        statusLabel.setText(message);
    }

    private static void zero(char[]... arrays) {
        for (char[] arr : arrays) {
            if (arr != null) {
                Arrays.fill(arr, '\0');
            }
        }
    }
}
