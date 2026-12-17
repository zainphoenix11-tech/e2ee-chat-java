package com.e2ee.client.ui;

import com.e2ee.client.AuthClient;
import com.e2ee.client.ChatClient;
import com.e2ee.client.store.ContactStore;
import com.e2ee.server.AccountStore;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.Locale;

/**
 * Modal dialog to add a contact by username using a {@code LOOKUP_KEYS} directory check.
 * Server-returned keys are stored only for mismatch detection, never blindly trusted.
 */
public final class AddContactDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    private final ChatClient client;
    private final String selfUsername;
    private final ContactStore contactStore;
    private final JTextField usernameField = new JTextField(20);
    private final JLabel statusLabel = new JLabel(" ");
    private final JButton addButton = new JButton("Add Contact");
    private final JButton cancelButton = new JButton("Cancel");

    private AuthClient.DirectoryKeys result;

    private AddContactDialog(
            JFrame owner, ChatClient client, String selfUsername, ContactStore contactStore) {
        super(owner, "Add Contact", true);
        this.client = client;
        this.selfUsername = ContactStore.canonicalize(selfUsername);
        this.contactStore = contactStore;
        setMinimumSize(new Dimension(420, 195));
        setResizable(false);
        buildUi();
        pack();
        setLocationRelativeTo(owner);
    }

    public static AuthClient.DirectoryKeys prompt(
            JFrame owner, ChatClient client, String selfUsername, ContactStore contactStore) {
        AddContactDialog dialog = new AddContactDialog(owner, client, selfUsername, contactStore);
        dialog.setVisible(true);
        return dialog.result;
    }

    private void buildUi() {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBackground(DarkTheme.BG_PANEL);
        root.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        JLabel info = new JLabel(
                "<html>Enter a username to look up their directory keys. "
                        + "Keys from the server are checked against their signed hello (never blindly trusted).</html>");
        info.setForeground(DarkTheme.TEXT_MUTED);
        root.add(info, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBackground(DarkTheme.BG_PANEL);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        JLabel userLbl = new JLabel("Username:");
        userLbl.setForeground(DarkTheme.TEXT_PRIMARY);
        form.add(userLbl, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        usernameField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(5, 8, 5, 8)));
        usernameField.addActionListener(e -> onAdd());
        form.add(usernameField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.gridwidth = 2;
        statusLabel.setForeground(DarkTheme.DANGER_FG);
        form.add(statusLabel, gbc);

        root.add(form, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setBackground(DarkTheme.BG_PANEL);
        DarkTheme.styleButton(cancelButton, DarkTheme.ButtonStyle.SECONDARY);
        cancelButton.addActionListener(e -> dispose());
        DarkTheme.styleButton(addButton, DarkTheme.ButtonStyle.PRIMARY);
        addButton.addActionListener(e -> onAdd());
        footer.add(cancelButton);
        footer.add(addButton);
        root.add(footer, BorderLayout.SOUTH);

        getRootPane().setDefaultButton(addButton);
        setContentPane(root);
    }

    private void onAdd() {
        String raw = usernameField.getText().trim();
        if (!AccountStore.isValidUsername(raw)) {
            statusLabel.setForeground(DarkTheme.DANGER_FG);
            statusLabel.setText("Username must be 3-32 letters, numbers, or underscores.");
            return;
        }
        String canonical = raw.toLowerCase(Locale.ROOT);
        if (canonical.equals(selfUsername)) {
            statusLabel.setForeground(DarkTheme.DANGER_FG);
            statusLabel.setText("You cannot add yourself as a contact.");
            return;
        }
        if (contactStore.contains(canonical)) {
            statusLabel.setForeground(DarkTheme.DANGER_FG);
            statusLabel.setText(canonical + " is already in your contacts.");
            return;
        }
        if (contactStore.size() >= ContactStore.MAX_CONTACTS) {
            statusLabel.setForeground(DarkTheme.DANGER_FG);
            statusLabel.setText("Contact limit reached (max " + ContactStore.MAX_CONTACTS + ").");
            return;
        }

        setBusy(true, "Looking up directory keys...");
        SwingWorker<AuthClient.DirectoryKeys, Void> worker = new SwingWorker<>() {
            private Exception failure;

            @Override
            protected AuthClient.DirectoryKeys doInBackground() {
                try {
                    return client.lookupKeys(canonical);
                } catch (Exception ex) {
                    failure = ex;
                    return null;
                }
            }

            @Override
            protected void done() {
                setBusy(false, " ");
                if (failure != null) {
                    statusLabel.setForeground(DarkTheme.DANGER_FG);
                    statusLabel.setText(failure.getMessage());
                    return;
                }
                try {
                    result = get();
                    dispose();
                } catch (Exception ex) {
                    statusLabel.setForeground(DarkTheme.DANGER_FG);
                    statusLabel.setText(ex.getMessage());
                }
            }
        };
        worker.execute();
    }

    private void setBusy(boolean busy, String message) {
        addButton.setEnabled(!busy);
        usernameField.setEnabled(!busy);
        statusLabel.setForeground(busy ? DarkTheme.TEXT_MUTED : DarkTheme.DANGER_FG);
        statusLabel.setText(message);
    }
}
