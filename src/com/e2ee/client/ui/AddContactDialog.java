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

    private JPanel rootPanel;
    private JLabel infoLabel;
    private JLabel userLabel;
    private Runnable themeUnsub;
    private AuthClient.DirectoryKeys result;

    private AddContactDialog(
            JFrame owner, ChatClient client, String selfUsername, ContactStore contactStore) {
        super(owner, "Add Contact", true);
        this.client = client;
        this.selfUsername = ContactStore.canonicalize(selfUsername);
        this.contactStore = contactStore;
        setMinimumSize(new Dimension(440, 215));
        setResizable(false);
        buildUi();
        applyTheme(ThemeManager.current());
        themeUnsub = ThemeManager.onThemeChanged(this::applyTheme);
        pack();
        setLocationRelativeTo(owner);
    }

    @Override
    public void dispose() {
        if (themeUnsub != null) {
            themeUnsub.run();
            themeUnsub = null;
        }
        super.dispose();
    }

    public static AuthClient.DirectoryKeys prompt(
            JFrame owner, ChatClient client, String selfUsername, ContactStore contactStore) {
        AddContactDialog dialog = new AddContactDialog(owner, client, selfUsername, contactStore);
        dialog.setVisible(true);
        return dialog.result;
    }

    private void buildUi() {
        rootPanel = new JPanel(new BorderLayout(10, 12));
        rootPanel.setBorder(BorderFactory.createEmptyBorder(16, 18, 16, 18));

        ModernUi.ModernCardPanel card = new ModernUi.ModernCardPanel(14, true);
        card.setLayout(new BorderLayout(10, 12));
        card.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        infoLabel = new JLabel(
                "<html>Enter a username to look up their directory keys. "
                        + "Keys from the server are checked against their signed hello (never blindly trusted).</html>");
        card.add(infoLabel, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        userLabel = new JLabel("Username:");
        userLabel.setFont(DarkTheme.UI_FONT_BOLD);
        form.add(userLabel, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        ModernUi.styleTextInput(usernameField);
        usernameField.addActionListener(e -> onAdd());
        form.add(usernameField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.gridwidth = 2;
        form.add(statusLabel, gbc);

        card.add(form, BorderLayout.CENTER);
        rootPanel.add(card, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setOpaque(false);
        ModernUi.styleButton(cancelButton, DarkTheme.ButtonStyle.SECONDARY);
        cancelButton.addActionListener(e -> dispose());
        ModernUi.styleButton(addButton, DarkTheme.ButtonStyle.PRIMARY);
        addButton.addActionListener(e -> onAdd());
        footer.add(cancelButton);
        footer.add(addButton);
        rootPanel.add(footer, BorderLayout.SOUTH);

        getRootPane().setDefaultButton(addButton);
        setContentPane(rootPanel);
    }

    private void applyTheme(ThemePalette p) {
        if (rootPanel != null) {
            rootPanel.setBackground(p.canvasBg);
        }
        if (infoLabel != null) {
            infoLabel.setForeground(p.textMuted);
        }
        if (userLabel != null) {
            userLabel.setForeground(p.textPrimary);
        }
        statusLabel.setForeground(p.dangerFg);
        ModernUi.styleTextInput(usernameField);
        repaint();
    }

    private void onAdd() {
        ThemePalette p = ThemeManager.current();
        String raw = usernameField.getText().trim();
        if (!AccountStore.isValidUsername(raw)) {
            statusLabel.setForeground(p.dangerFg);
            statusLabel.setText("Username must be 3-32 letters, numbers, or underscores.");
            return;
        }
        String canonical = raw.toLowerCase(Locale.ROOT);
        if (canonical.equals(selfUsername)) {
            statusLabel.setForeground(p.dangerFg);
            statusLabel.setText("You cannot add yourself as a contact.");
            return;
        }
        if (contactStore.contains(canonical)) {
            statusLabel.setForeground(p.dangerFg);
            statusLabel.setText(canonical + " is already in your contacts.");
            return;
        }
        if (contactStore.size() >= ContactStore.MAX_CONTACTS) {
            statusLabel.setForeground(p.dangerFg);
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
                ThemePalette cur = ThemeManager.current();
                if (failure != null) {
                    statusLabel.setForeground(cur.dangerFg);
                    statusLabel.setText(failure.getMessage());
                    return;
                }
                try {
                    result = get();
                    dispose();
                } catch (Exception ex) {
                    statusLabel.setForeground(cur.dangerFg);
                    statusLabel.setText(ex.getMessage());
                }
            }
        };
        worker.execute();
    }

    private void setBusy(boolean busy, String message) {
        ThemePalette p = ThemeManager.current();
        addButton.setEnabled(!busy);
        usernameField.setEnabled(!busy);
        statusLabel.setForeground(busy ? p.textMuted : p.dangerFg);
        statusLabel.setText(message);
    }
}
