package com.e2ee.client.ui;

import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.AuthCrypto;

import javax.swing.BorderFactory;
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
import java.util.Arrays;

/**
 * Account and privacy settings dialog:
 * <ul>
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

    private final JCheckBox paddingCheckBox =
            new JCheckBox("Pad all envelopes to 8192 bytes (split larger payloads)");
    private final JCheckBox dummyCheckBox =
            new JCheckBox("Send encrypted dummy frames when idle");
    private final JComboBox<IntervalChoice> intervalCombo = new JComboBox<>(INTERVAL_CHOICES);
    private final JButton applyTrafficButton = new JButton("Apply Traffic Settings");
    private final JLabel trafficStatusLabel = new JLabel(" ");

    private final JPasswordField currentPasswordField = new JPasswordField(20);
    private final JPasswordField duressPasswordField = new JPasswordField(20);
    private final JPasswordField confirmDuressField = new JPasswordField(20);
    private final JLabel statusLabel = new JLabel(" ");
    private final JButton saveButton = new JButton("Save Duress Password");
    private final JButton closeButton = new JButton("Close");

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

        setMinimumSize(new Dimension(540, 480));
        setResizable(false);
        buildUi();
        pack();
        setLocationRelativeTo(owner);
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
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBackground(DarkTheme.BG_PANEL);
        root.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        JPanel sections = new JPanel(new BorderLayout(0, 12));
        sections.setBackground(DarkTheme.BG_PANEL);
        sections.add(buildTrafficSection(), BorderLayout.NORTH);
        sections.add(buildDuressSection(), BorderLayout.CENTER);
        root.add(sections, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setBackground(DarkTheme.BG_PANEL);
        DarkTheme.styleButton(closeButton, DarkTheme.ButtonStyle.SECONDARY);
        closeButton.addActionListener(e -> dispose());
        footer.add(closeButton);
        root.add(footer, BorderLayout.SOUTH);

        setContentPane(root);
    }

    private JPanel buildTrafficSection() {
        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.setBackground(DarkTheme.BG_SURFACE);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(10, 12, 10, 12)));

        JLabel title = new JLabel("Traffic Padding (Anti-Metadata Analysis)");
        title.setForeground(DarkTheme.ACCENT);
        title.setFont(DarkTheme.UI_FONT_BOLD);
        panel.add(title, BorderLayout.NORTH);

        JPanel body = new JPanel(new GridBagLayout());
        body.setBackground(DarkTheme.BG_SURFACE);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(3, 0, 3, 0);

        DarkTheme.styleCheckBox(paddingCheckBox, DarkTheme.BG_SURFACE);
        DarkTheme.styleCheckBox(dummyCheckBox, DarkTheme.BG_SURFACE);

        gbc.gridy = 0;
        body.add(paddingCheckBox, gbc);

        gbc.gridy = 1;
        body.add(dummyCheckBox, gbc);

        gbc.gridy = 2;
        gbc.gridwidth = 1;
        gbc.weightx = 0;
        JLabel intervalLabel = new JLabel("Idle dummy interval:");
        intervalLabel.setForeground(DarkTheme.TEXT_PRIMARY);
        body.add(intervalLabel, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.insets = new Insets(3, 8, 3, 0);
        intervalCombo.setBackground(DarkTheme.BG_PANEL);
        intervalCombo.setForeground(DarkTheme.TEXT_PRIMARY);
        intervalCombo.setFont(DarkTheme.UI_FONT);
        intervalCombo.setFocusable(false);
        body.add(intervalCombo, gbc);

        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 2;
        gbc.insets = new Insets(4, 0, 0, 0);
        JLabel hint = new JLabel(
                "Hides message sizes and timing; receivers drop dummy packets after ECDSA verification.");
        hint.setForeground(DarkTheme.TEXT_MUTED);
        hint.setFont(DarkTheme.UI_FONT);
        body.add(hint, gbc);

        panel.add(body, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new BorderLayout(8, 0));
        bottom.setBackground(DarkTheme.BG_SURFACE);
        trafficStatusLabel.setForeground(DarkTheme.TEXT_MUTED);
        trafficStatusLabel.setFont(DarkTheme.UI_FONT);
        DarkTheme.styleButton(applyTrafficButton, DarkTheme.ButtonStyle.PRIMARY);
        applyTrafficButton.addActionListener(e -> onApplyTraffic());
        bottom.add(trafficStatusLabel, BorderLayout.CENTER);
        bottom.add(applyTrafficButton, BorderLayout.EAST);
        panel.add(bottom, BorderLayout.SOUTH);

        return panel;
    }

    private JPanel buildDuressSection() {
        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.setBackground(DarkTheme.BG_SURFACE);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(10, 12, 10, 12)));

        JLabel title = new JLabel("Duress Password (Panic Wipe)");
        title.setForeground(DarkTheme.ACCENT);
        title.setFont(DarkTheme.UI_FONT_BOLD);
        panel.add(title, BorderLayout.NORTH);

        JPanel center = new JPanel(new BorderLayout(0, 8));
        center.setBackground(DarkTheme.BG_SURFACE);

        JTextArea info = new JTextArea(duressAvailable
                ? "Configure a local duress password (minimum " + AuthCrypto.MIN_DURESS_PASSWORD_LENGTH
                        + " characters, different from your normal password). Only a salted PBKDF2 "
                        + "hash is stored locally. Entering it at login deletes this account's local "
                        + "directory and opens an offline decoy session."
                : "Duress password requires an account vault (log in with an account to configure it).");
        info.setEditable(false);
        info.setLineWrap(true);
        info.setWrapStyleWord(true);
        info.setFocusable(false);
        info.setBackground(DarkTheme.BG_PANEL);
        info.setForeground(DarkTheme.TEXT_MUTED);
        info.setFont(DarkTheme.UI_FONT);
        info.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        center.add(info, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBackground(DarkTheme.BG_SURFACE);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        addRow(form, gbc, 0, "Normal Password:", currentPasswordField);
        addRow(form, gbc, 1, "Duress Password:", duressPasswordField);
        addRow(form, gbc, 2, "Confirm Duress Password:", confirmDuressField);

        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 2;
        statusLabel.setForeground(DarkTheme.TEXT_MUTED);
        statusLabel.setFont(DarkTheme.UI_FONT);
        form.add(statusLabel, gbc);
        center.add(form, BorderLayout.CENTER);
        panel.add(center, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        bottom.setBackground(DarkTheme.BG_SURFACE);
        DarkTheme.styleButton(saveButton, DarkTheme.ButtonStyle.SECONDARY);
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

    private void onApplyTraffic() {
        IntervalChoice selected = (IntervalChoice) intervalCombo.getSelectedItem();
        long intervalMs = selected != null ? selected.ms() : 3_000L;
        AccountStorage.TrafficPaddingSettings settings = new AccountStorage.TrafficPaddingSettings(
                paddingCheckBox.isSelected(),
                dummyCheckBox.isSelected(),
                intervalMs);
        if (trafficSaver == null) {
            trafficStatusLabel.setForeground(DarkTheme.SUCCESS_FG);
            trafficStatusLabel.setText("Applied.");
            return;
        }
        try {
            trafficSaver.save(settings);
            trafficStatusLabel.setForeground(DarkTheme.SUCCESS_FG);
            trafficStatusLabel.setText(
                    "Saved: padding=" + (settings.paddingEnabled() ? "ON" : "OFF")
                            + ", dummy=" + (settings.dummyEnabled() ? "ON" : "OFF") + ".");
        } catch (Exception ex) {
            trafficStatusLabel.setForeground(DarkTheme.DANGER_FG);
            trafficStatusLabel.setText(ex.getMessage());
        }
    }

    private static void addRow(
            JPanel panel, GridBagConstraints gbc, int row, String label, JPasswordField field) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.weightx = 0;
        JLabel lbl = new JLabel(label);
        lbl.setForeground(DarkTheme.TEXT_PRIMARY);
        panel.add(lbl, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(5, 8, 5, 8)));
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
            statusLabel.setForeground(DarkTheme.TEXT_MUTED);
            statusLabel.setText(message);
        }
    }

    private void setBusy(boolean busy) {
        setBusy(busy, null);
    }

    private void setStatus(String message, boolean error) {
        statusLabel.setForeground(error ? DarkTheme.DANGER_FG : DarkTheme.SUCCESS_FG);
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
