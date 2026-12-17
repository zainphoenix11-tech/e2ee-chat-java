package com.e2ee.client.ui;

import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.AuthCrypto;

import javax.swing.BorderFactory;
import javax.swing.JButton;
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
 * Account settings dialog allowing the user to configure a local duress (panic wipe) password
 * after verifying their current normal password against the local encrypted vault.
 */
public final class SettingsDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    @FunctionalInterface
    public interface DuressSaver {
        void save(char[] currentPassword, char[] duressPassword) throws Exception;
    }

    private final DuressSaver saver;
    private final JPasswordField currentPasswordField = new JPasswordField(20);
    private final JPasswordField duressPasswordField = new JPasswordField(20);
    private final JPasswordField confirmDuressField = new JPasswordField(20);
    private final JLabel statusLabel = new JLabel(" ");
    private final JButton saveButton = new JButton("Save Duress Password");
    private final JButton closeButton = new JButton("Close");

    public SettingsDialog(JFrame owner, String username, AccountStorage accountStorage) {
        this(owner, username, (currentPw, duressPw) -> {
            if (accountStorage == null) {
                throw new IllegalStateException("Current normal password is incorrect.");
            }
            accountStorage.saveDuressPassword(currentPw, duressPw);
        });
    }

    public SettingsDialog(JFrame owner, String username, DuressSaver saver) {
        super(owner, "Settings (" + username + ")", true);
        this.saver = saver;
        setMinimumSize(new Dimension(480, 320));
        setResizable(false);
        buildUi();
        pack();
        setLocationRelativeTo(owner);
    }

    private void buildUi() {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBackground(DarkTheme.BG_PANEL);
        root.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        JTextArea info = new JTextArea(
                "Configure a local duress password (minimum " + AuthCrypto.MIN_DURESS_PASSWORD_LENGTH
                        + " characters, different from your normal password). "
                        + "Only a salted PBKDF2 hash is stored locally. Entering it at login "
                        + "deletes this account's local directory and opens an offline decoy session.");
        info.setEditable(false);
        info.setLineWrap(true);
        info.setWrapStyleWord(true);
        info.setFocusable(false);
        info.setBackground(DarkTheme.BG_SURFACE);
        info.setForeground(DarkTheme.TEXT_MUTED);
        info.setFont(DarkTheme.UI_FONT);
        info.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        root.add(info, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBackground(DarkTheme.BG_PANEL);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 4, 5, 4);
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

        root.add(form, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setBackground(DarkTheme.BG_PANEL);
        DarkTheme.styleButton(closeButton, DarkTheme.ButtonStyle.SECONDARY);
        closeButton.addActionListener(e -> dispose());
        DarkTheme.styleButton(saveButton, DarkTheme.ButtonStyle.PRIMARY);
        saveButton.addActionListener(e -> onSave());
        footer.add(closeButton);
        footer.add(saveButton);
        root.add(footer, BorderLayout.SOUTH);

        getRootPane().setDefaultButton(saveButton);
        setContentPane(root);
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
        saveButton.setEnabled(!busy);
        closeButton.setEnabled(!busy);
        currentPasswordField.setEnabled(!busy);
        duressPasswordField.setEnabled(!busy);
        confirmDuressField.setEnabled(!busy);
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
