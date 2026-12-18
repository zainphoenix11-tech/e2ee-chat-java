package com.e2ee.client.ui;

import com.e2ee.client.store.AccountStorage;
import com.e2ee.crypto.GroupVault;
import com.e2ee.crypto.ShamirSecretSharing;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

/**
 * Shamir Split-Key Group Vault dialog (Spec 3.6).
 */
public final class GroupVaultDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    public record EligibleRecipient(String username, String roomId) {
        @Override
        public String toString() {
            return username;
        }
    }

    public record ShareAssignment(
            int shareIndex,
            String share,
            String recipientUsername,
            String roomId) {
    }

    public interface Actions {
        List<EligibleRecipient> getEligibleRecipients();

        List<String> sendShares(
                String vaultId, int threshold, int total, List<ShareAssignment> assignments)
                throws Exception;
    }

    private final Actions actions;
    private final Supplier<List<AccountStorage.ReceivedShare>> receivedSharesSupplier;

    private final JTextArea secretInput = new JTextArea(3, 40);
    private final JSpinner totalSpinner = new JSpinner(
            new SpinnerNumberModel(3, ShamirSecretSharing.MIN_THRESHOLD, ShamirSecretSharing.MAX_SHARES, 1));
    private final JSpinner thresholdSpinner = new JSpinner(
            new SpinnerNumberModel(2, ShamirSecretSharing.MIN_THRESHOLD, ShamirSecretSharing.MAX_SHARES, 1));
    private final JButton createButton = new JButton("Create Vault");
    private final JLabel createStatusLabel = new JLabel(" ");
    private final JPanel createdOutputPanel = new JPanel();

    private final JLabel receivedHeaderLabel = new JLabel("2. Received Shares (0)");
    private final JPanel receivedListPanel = new JPanel();

    private final JTextArea unlockBlobArea = new JTextArea(2, 40);
    private final JTextArea unlockSharesArea = new JTextArea(4, 40);
    private final JButton unlockButton = new JButton("Unlock Vault");
    private final JLabel unlockStatusLabel = new JLabel(" ");
    private final JTextArea unlockedSecretArea = new JTextArea(3, 40);

    private GroupVault.CreatedVault currentCreatedVault;
    private final List<JComboBox<String>> recipientCombos = new ArrayList<>();

    private JPanel rootPanel;
    private JLabel headerTitleLabel;
    private JScrollPane mainScroll;
    private final List<JLabel> primaryLabels = new ArrayList<>();
    private final List<JScrollPane> monoScrolls = new ArrayList<>();
    private Runnable themeUnsub;

    public GroupVaultDialog(
            JFrame owner,
            Actions actions,
            Supplier<List<AccountStorage.ReceivedShare>> receivedSharesSupplier) {
        super(owner, "Shamir Group Vault", false);
        this.actions = actions;
        this.receivedSharesSupplier = receivedSharesSupplier;
        setMinimumSize(new Dimension(700, 680));
        setPreferredSize(new Dimension(760, 760));
        buildUi();
        applyTheme(ThemeManager.current());
        themeUnsub = ThemeManager.onThemeChanged(this::applyTheme);
        refreshReceivedShares();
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

    private void buildUi() {
        rootPanel = new JPanel(new BorderLayout(10, 10));
        rootPanel.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        ModernUi.ModernCardPanel header = new ModernUi.ModernCardPanel(12, true);
        header.setLayout(new BorderLayout(8, 0));
        header.setBorder(BorderFactory.createEmptyBorder(9, 14, 9, 14));
        headerTitleLabel = new JLabel(
                "Shamir Group Vault (AES-256-GCM + GF(2^521 - 1) Secret Sharing)");
        headerTitleLabel.setFont(DarkTheme.UI_FONT_BOLD);
        header.add(headerTitleLabel, BorderLayout.WEST);

        JButton closeBtn = new JButton("Close");
        ModernUi.styleButton(closeBtn, DarkTheme.ButtonStyle.SECONDARY);
        closeBtn.addActionListener(e -> dispose());
        header.add(closeBtn, BorderLayout.EAST);
        rootPanel.add(header, BorderLayout.NORTH);

        JPanel sections = new JPanel();
        sections.setLayout(new BoxLayout(sections, BoxLayout.Y_AXIS));
        sections.setOpaque(false);
        sections.add(buildCreateSection());
        sections.add(Box.createVerticalStrut(10));
        sections.add(buildReceivedSection());
        sections.add(Box.createVerticalStrut(10));
        sections.add(buildUnlockSection());

        mainScroll = new JScrollPane(sections);
        ModernUi.styleScrollPane(mainScroll, false);
        mainScroll.getViewport().setOpaque(false);
        rootPanel.add(mainScroll, BorderLayout.CENTER);

        setContentPane(rootPanel);
    }

    private JPanel buildCreateSection() {
        JPanel card = createSectionCard("1. Create Split-Key Vault");

        JLabel secretLabel = trackedLabel("Secret text to encrypt:");
        secretLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(secretLabel);
        card.add(Box.createVerticalStrut(4));

        ModernUi.styleTextArea(secretInput, true);
        JScrollPane secretScroll = wrapMonoScroll(secretInput, 78);
        card.add(secretScroll);
        card.add(Box.createVerticalStrut(8));

        JPanel nkRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        nkRow.setOpaque(false);
        nkRow.setAlignmentX(Component.LEFT_ALIGNMENT);

        JLabel nLabel = trackedLabel("Total shares (N: 2-6):");
        styleSpinner(totalSpinner);
        JLabel kLabel = trackedLabel("Threshold (K: 2-N):");
        styleSpinner(thresholdSpinner);

        ModernUi.styleButton(createButton, DarkTheme.ButtonStyle.PRIMARY);
        createButton.addActionListener(e -> onCreateVault());

        nkRow.add(nLabel);
        nkRow.add(totalSpinner);
        nkRow.add(kLabel);
        nkRow.add(thresholdSpinner);
        nkRow.add(createButton);
        card.add(nkRow);
        card.add(Box.createVerticalStrut(4));

        createStatusLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(createStatusLabel);

        createdOutputPanel.setLayout(new BoxLayout(createdOutputPanel, BoxLayout.Y_AXIS));
        createdOutputPanel.setOpaque(false);
        createdOutputPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        createdOutputPanel.setVisible(false);
        card.add(Box.createVerticalStrut(6));
        card.add(createdOutputPanel);

        return card;
    }

    private JPanel buildReceivedSection() {
        JPanel card = createSectionCard(null);
        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.setOpaque(false);
        top.setAlignmentX(Component.LEFT_ALIGNMENT);

        receivedHeaderLabel.setFont(DarkTheme.UI_FONT_BOLD);
        primaryLabels.add(receivedHeaderLabel);
        top.add(receivedHeaderLabel, BorderLayout.WEST);

        JButton refreshBtn = new JButton("Refresh");
        ModernUi.styleButton(refreshBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 10, 3, 10), 8);
        refreshBtn.addActionListener(e -> refreshReceivedShares());
        top.add(refreshBtn, BorderLayout.EAST);

        card.add(top);
        card.add(Box.createVerticalStrut(6));

        receivedListPanel.setLayout(new BoxLayout(receivedListPanel, BoxLayout.Y_AXIS));
        receivedListPanel.setOpaque(false);
        receivedListPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(receivedListPanel);
        return card;
    }

    private JPanel buildUnlockSection() {
        JPanel card = createSectionCard("3. Unlock Vault");

        JLabel blobLabel = trackedLabel("Vault blob (Base64):");
        blobLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(blobLabel);
        card.add(Box.createVerticalStrut(4));

        ModernUi.styleTextArea(unlockBlobArea, true);
        card.add(wrapMonoScroll(unlockBlobArea, 64));
        card.add(Box.createVerticalStrut(6));

        JLabel sharesLabel = trackedLabel("Shares (one per line, at least K):");
        sharesLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(sharesLabel);
        card.add(Box.createVerticalStrut(4));

        ModernUi.styleTextArea(unlockSharesArea, true);
        card.add(wrapMonoScroll(unlockSharesArea, 90));
        card.add(Box.createVerticalStrut(8));

        JPanel actionRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        actionRow.setOpaque(false);
        actionRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        ModernUi.styleButton(unlockButton, DarkTheme.ButtonStyle.PRIMARY);
        unlockButton.addActionListener(e -> onUnlockVault());
        JButton clearUnlockBtn = new JButton("Clear");
        ModernUi.styleButton(clearUnlockBtn, DarkTheme.ButtonStyle.SECONDARY);
        clearUnlockBtn.addActionListener(e -> {
            unlockBlobArea.setText("");
            unlockSharesArea.setText("");
            unlockedSecretArea.setText("");
            unlockedSecretArea.setVisible(false);
            unlockStatusLabel.setText(" ");
            revalidate();
        });
        actionRow.add(unlockButton);
        actionRow.add(clearUnlockBtn);
        actionRow.add(unlockStatusLabel);
        card.add(actionRow);
        card.add(Box.createVerticalStrut(6));

        ModernUi.styleTextArea(unlockedSecretArea, false);
        unlockedSecretArea.setVisible(false);
        card.add(wrapMonoScroll(unlockedSecretArea, 84));

        return card;
    }

    private void applyTheme(ThemePalette p) {
        if (rootPanel != null) {
            rootPanel.setBackground(p.canvasBg);
        }
        if (headerTitleLabel != null) {
            headerTitleLabel.setForeground(p.accentHighlight);
        }
        for (JLabel lbl : primaryLabels) {
            lbl.setForeground(p.textPrimary);
        }
        ModernUi.styleTextArea(secretInput, true);
        ModernUi.styleTextArea(unlockBlobArea, true);
        ModernUi.styleTextArea(unlockSharesArea, true);
        ModernUi.styleTextArea(unlockedSecretArea, false);
        unlockedSecretArea.setForeground(p.verifiedFg);
        styleSpinner(totalSpinner);
        styleSpinner(thresholdSpinner);
        for (JScrollPane sp : monoScrolls) {
            ModernUi.styleScrollPane(sp, true);
        }
        if (currentCreatedVault != null) {
            renderCreatedVaultOutput();
        }
        refreshReceivedShares();
        repaint();
    }

    private JLabel trackedLabel(String text) {
        JLabel lbl = new JLabel(text);
        primaryLabels.add(lbl);
        return lbl;
    }

    private JScrollPane wrapMonoScroll(JTextArea area, int maxHeight) {
        area.setLineWrap(true);
        area.setWrapStyleWord(false);
        area.setFont(DarkTheme.MONO_FONT);
        JScrollPane sp = new JScrollPane(area);
        sp.setAlignmentX(Component.LEFT_ALIGNMENT);
        sp.setMaximumSize(new Dimension(Integer.MAX_VALUE, maxHeight));
        ModernUi.styleScrollPane(sp, true);
        monoScrolls.add(sp);
        return sp;
    }

    private void onCreateVault() {
        ThemePalette p = ThemeManager.current();
        String secretText = secretInput.getText();
        if (secretText == null || secretText.isBlank()) {
            createStatusLabel.setForeground(p.dangerFg);
            createStatusLabel.setText("Enter secret text to encrypt and split.");
            return;
        }
        int n = ((Number) totalSpinner.getValue()).intValue();
        int k = ((Number) thresholdSpinner.getValue()).intValue();
        if (k < ShamirSecretSharing.MIN_THRESHOLD || n < k || n > ShamirSecretSharing.MAX_SHARES) {
            createStatusLabel.setForeground(p.dangerFg);
            createStatusLabel.setText("Parameters must satisfy 2 <= K <= N <= 6.");
            return;
        }

        try {
            currentCreatedVault = GroupVault.createVault(secretText, n, k);
            createStatusLabel.setForeground(p.verifiedFg);
            createStatusLabel.setText("Created vault " + currentCreatedVault.vaultId()
                    + " (requires " + k + " of " + n + " shares).");
            renderCreatedVaultOutput();
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            createStatusLabel.setForeground(p.dangerFg);
            createStatusLabel.setText("Failed to create vault: " + ex.getMessage());
        }
    }

    private void renderCreatedVaultOutput() {
        ThemePalette p = ThemeManager.current();
        createdOutputPanel.removeAll();
        recipientCombos.clear();
        if (currentCreatedVault == null) {
            createdOutputPanel.setVisible(false);
            return;
        }

        List<EligibleRecipient> eligible = actions.getEligibleRecipients();

        JPanel blobHeader = new JPanel(new BorderLayout(6, 0));
        blobHeader.setOpaque(false);
        blobHeader.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel blobLbl = new JLabel("Vault Blob (share with group; requires K shares to unlock):");
        blobLbl.setForeground(p.textMuted);
        JPanel blobBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        blobBtns.setOpaque(false);
        JButton copyBlobBtn = new JButton("Copy Blob");
        ModernUi.styleButton(copyBlobBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 9, 3, 9), 8);
        copyBlobBtn.addActionListener(e -> copyToClipboard(currentCreatedVault.vaultBlob(), copyBlobBtn));
        JButton loadBlobBtn = new JButton("Use in Unlock");
        ModernUi.styleButton(loadBlobBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 9, 3, 9), 8);
        loadBlobBtn.addActionListener(e -> unlockBlobArea.setText(currentCreatedVault.vaultBlob()));
        blobBtns.add(copyBlobBtn);
        blobBtns.add(loadBlobBtn);
        blobHeader.add(blobLbl, BorderLayout.WEST);
        blobHeader.add(blobBtns, BorderLayout.EAST);
        createdOutputPanel.add(blobHeader);

        JTextArea blobBox = new JTextArea(currentCreatedVault.vaultBlob(), 2, 40);
        blobBox.setLineWrap(true);
        blobBox.setWrapStyleWord(false);
        blobBox.setFont(DarkTheme.MONO_FONT);
        ModernUi.styleTextArea(blobBox, false);
        JScrollPane blobScroll = new JScrollPane(blobBox);
        blobScroll.setAlignmentX(Component.LEFT_ALIGNMENT);
        blobScroll.setMaximumSize(new Dimension(Integer.MAX_VALUE, 56));
        ModernUi.styleScrollPane(blobScroll, true);
        createdOutputPanel.add(blobScroll);
        createdOutputPanel.add(Box.createVerticalStrut(6));

        List<String> shares = currentCreatedVault.shares();
        for (int i = 0; i < shares.size(); i++) {
            int shareIndex = i + 1;
            String share = shares.get(i);

            ModernUi.ModernCardPanel shareRow = new ModernUi.ModernCardPanel(10, false);
            shareRow.setLayout(new BorderLayout(6, 4));
            shareRow.setBorder(BorderFactory.createEmptyBorder(7, 9, 7, 9));
            shareRow.setAlignmentX(Component.LEFT_ALIGNMENT);

            JPanel top = new JPanel(new BorderLayout(6, 0));
            top.setOpaque(false);
            JLabel idxLbl = new JLabel("Share " + shareIndex + " of " + currentCreatedVault.total());
            idxLbl.setForeground(p.textPrimary);
            idxLbl.setFont(DarkTheme.UI_FONT_BOLD);
            top.add(idxLbl, BorderLayout.WEST);

            JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
            controls.setOpaque(false);

            JComboBox<String> recipientCombo = new JComboBox<>();
            recipientCombo.addItem(eligible.isEmpty() ? "(No online pinned peers)" : "(Select recipient)");
            for (EligibleRecipient r : eligible) {
                recipientCombo.addItem(r.username());
            }
            if (i < eligible.size()) {
                recipientCombo.setSelectedIndex(i + 1);
            }
            ModernUi.styleComboBox(recipientCombo);
            recipientCombos.add(recipientCombo);

            JButton copyShareBtn = new JButton("Copy");
            ModernUi.styleButton(copyShareBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 9, 3, 9), 8);
            copyShareBtn.addActionListener(e -> copyToClipboard(share, copyShareBtn));

            controls.add(recipientCombo);
            controls.add(copyShareBtn);
            top.add(controls, BorderLayout.EAST);
            shareRow.add(top, BorderLayout.NORTH);

            JTextField shareField = new JTextField(share);
            shareField.setEditable(false);
            shareField.setFont(DarkTheme.MONO_FONT);
            ModernUi.styleTextInput(shareField, new Insets(4, 7, 4, 7), 8);
            shareRow.add(shareField, BorderLayout.CENTER);

            createdOutputPanel.add(shareRow);
            createdOutputPanel.add(Box.createVerticalStrut(4));
        }

        JPanel sendBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        sendBar.setOpaque(false);
        sendBar.setAlignmentX(Component.LEFT_ALIGNMENT);
        JButton sendBtn = new JButton("Send Assigned Key-Share Envelopes");
        ModernUi.styleButton(sendBtn, DarkTheme.ButtonStyle.PRIMARY);
        sendBtn.setEnabled(!eligible.isEmpty());
        JLabel sendStatus = new JLabel(eligible.isEmpty()
                ? "Connect & exchange keys with peers to send encrypted key-share envelopes."
                : "Each assigned share is wrapped for ONE recipient only.");
        sendStatus.setForeground(p.textMuted);
        sendBtn.addActionListener(e -> onSendAssignedShares(eligible, sendStatus));
        sendBar.add(sendBtn);
        sendBar.add(sendStatus);
        createdOutputPanel.add(sendBar);

        createdOutputPanel.setVisible(true);
        createdOutputPanel.revalidate();
        createdOutputPanel.repaint();
        revalidate();
    }

    private void onSendAssignedShares(List<EligibleRecipient> eligibleSnapshot, JLabel sendStatus) {
        if (currentCreatedVault == null) {
            return;
        }
        ThemePalette p = ThemeManager.current();
        List<EligibleRecipient> currentEligible = actions.getEligibleRecipients();
        List<ShareAssignment> assignments = new ArrayList<>();
        List<String> shares = currentCreatedVault.shares();

        for (int i = 0; i < shares.size() && i < recipientCombos.size(); i++) {
            JComboBox<String> combo = recipientCombos.get(i);
            int selectedIdx = combo.getSelectedIndex();
            if (selectedIdx <= 0) {
                continue;
            }
            String username = String.valueOf(combo.getSelectedItem());
            EligibleRecipient match = currentEligible.stream()
                    .filter(r -> r.username().equals(username))
                    .findFirst()
                    .orElseGet(() -> eligibleSnapshot.stream()
                            .filter(r -> r.username().equals(username))
                            .findFirst()
                            .orElse(null));
            if (match != null) {
                assignments.add(new ShareAssignment(i + 1, shares.get(i), match.username(), match.roomId()));
            }
        }

        if (assignments.isEmpty()) {
            sendStatus.setForeground(p.dangerFg);
            sendStatus.setText("Select at least one online pinned recipient.");
            return;
        }

        try {
            List<String> sentTo = actions.sendShares(
                    currentCreatedVault.vaultId(),
                    currentCreatedVault.threshold(),
                    currentCreatedVault.total(),
                    assignments);
            if (sentTo.isEmpty()) {
                sendStatus.setForeground(p.dangerFg);
                sendStatus.setText("No key-share envelopes sent (recipients offline or blocked).");
            } else {
                sendStatus.setForeground(p.verifiedFg);
                sendStatus.setText("Sent encrypted key-share to: " + String.join(", ", sentTo));
            }
        } catch (Exception ex) {
            sendStatus.setForeground(p.dangerFg);
            sendStatus.setText("Send failed: " + ex.getMessage());
        }
    }

    public void refreshReceivedShares() {
        ThemePalette p = ThemeManager.current();
        List<AccountStorage.ReceivedShare> items = receivedSharesSupplier.get();
        receivedHeaderLabel.setText("2. Received Shares (" + items.size() + ")");
        receivedListPanel.removeAll();

        if (items.isEmpty()) {
            JLabel empty = new JLabel("No encrypted key-share envelopes received yet.");
            empty.setForeground(p.textMuted);
            empty.setAlignmentX(Component.LEFT_ALIGNMENT);
            receivedListPanel.add(empty);
        } else {
            for (AccountStorage.ReceivedShare item : items) {
                ModernUi.ModernCardPanel row = new ModernUi.ModernCardPanel(10, false);
                row.setLayout(new BorderLayout(6, 4));
                row.setBorder(BorderFactory.createEmptyBorder(7, 9, 7, 9));
                row.setAlignmentX(Component.LEFT_ALIGNMENT);

                JPanel top = new JPanel(new BorderLayout(6, 0));
                top.setOpaque(false);
                JLabel meta = new JLabel("Vault " + item.vaultId() + " | from " + item.from()
                        + " (" + item.shareIndex() + "/" + item.total()
                        + ", threshold " + item.threshold() + ")");
                meta.setForeground(p.textPrimary);
                top.add(meta, BorderLayout.WEST);

                JPanel btns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
                btns.setOpaque(false);
                JButton copyBtn = new JButton("Copy");
                ModernUi.styleButton(copyBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 9, 3, 9), 8);
                copyBtn.addActionListener(e -> copyToClipboard(item.share(), copyBtn));
                JButton appendBtn = new JButton("Add to Unlock");
                ModernUi.styleButton(appendBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 9, 3, 9), 8);
                appendBtn.addActionListener(e -> appendShareToUnlock(item.share()));
                btns.add(copyBtn);
                btns.add(appendBtn);
                top.add(btns, BorderLayout.EAST);
                row.add(top, BorderLayout.NORTH);

                JTextField shareField = new JTextField(item.share());
                shareField.setEditable(false);
                shareField.setFont(DarkTheme.MONO_FONT);
                ModernUi.styleTextInput(shareField, new Insets(4, 7, 4, 7), 8);
                row.add(shareField, BorderLayout.CENTER);

                receivedListPanel.add(row);
                receivedListPanel.add(Box.createVerticalStrut(4));
            }
        }
        receivedListPanel.revalidate();
        receivedListPanel.repaint();
    }

    private void appendShareToUnlock(String share) {
        String existing = unlockSharesArea.getText();
        if (existing == null || existing.isBlank()) {
            unlockSharesArea.setText(share);
            return;
        }
        for (String line : existing.split("\\R")) {
            if (line.trim().equals(share.trim())) {
                return;
            }
        }
        unlockSharesArea.setText(existing.stripTrailing() + "\n" + share);
    }

    private void onUnlockVault() {
        ThemePalette p = ThemeManager.current();
        String blob = unlockBlobArea.getText().trim();
        if (blob.isEmpty()) {
            unlockStatusLabel.setForeground(p.dangerFg);
            unlockStatusLabel.setText("Paste the Base64 vault blob first.");
            return;
        }
        List<String> shares = new ArrayList<>();
        for (String line : unlockSharesArea.getText().split("\\R")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty()) {
                shares.add(trimmed);
            }
        }
        if (shares.size() < ShamirSecretSharing.MIN_THRESHOLD) {
            unlockStatusLabel.setForeground(p.dangerFg);
            unlockStatusLabel.setText("Provide at least " + ShamirSecretSharing.MIN_THRESHOLD + " shares.");
            return;
        }

        String recovered = GroupVault.openVault(blob, shares);
        if (recovered == null) {
            unlockedSecretArea.setText("");
            unlockedSecretArea.setVisible(false);
            unlockStatusLabel.setForeground(p.dangerFg);
            unlockStatusLabel.setText(
                    "Unlock failed: fewer than K shares, wrong shares, or tampered vault blob.");
        } else {
            unlockStatusLabel.setForeground(p.verifiedFg);
            unlockStatusLabel.setText("Vault unlocked successfully.");
            unlockedSecretArea.setText(recovered);
            unlockedSecretArea.setVisible(true);
        }
        revalidate();
    }

    private JPanel createSectionCard(String title) {
        ModernUi.ModernCardPanel card = new ModernUi.ModernCardPanel(14, true);
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        if (title != null) {
            JLabel header = trackedLabel(title);
            header.setFont(DarkTheme.UI_FONT_BOLD);
            header.setAlignmentX(Component.LEFT_ALIGNMENT);
            card.add(header);
            card.add(Box.createVerticalStrut(6));
        }
        return card;
    }

    private static void styleSpinner(JSpinner spinner) {
        spinner.setPreferredSize(new Dimension(56, 28));
        ModernUi.styleSpinner(spinner);
    }

    private static void copyToClipboard(String text, JButton button) {
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
            String original = button.getText();
            button.setText("Copied");
            javax.swing.Timer timer = new javax.swing.Timer(1400, e -> button.setText(original));
            timer.setRepeats(false);
            timer.start();
        } catch (IllegalStateException ignored) {
            // Clipboard temporarily unavailable.
        }
    }
}
