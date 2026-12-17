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
 *
 * <p>Provides three workflows:
 * <ol>
 *   <li>Create: encrypts secret text with AES-256-GCM and splits the key into {@code N} Shamir
 *       shares with threshold {@code K} ({@code 2 <= K <= N <= 6}), with per-share copy and
 *       single-recipient {@code key-share} delivery.</li>
 *   <li>Received shares: lists incoming {@code key-share} payloads decrypted from peers.</li>
 *   <li>Unlock: combines a vault blob and at least {@code K} shares to recover the secret text.</li>
 * </ol>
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

    public GroupVaultDialog(
            JFrame owner,
            Actions actions,
            Supplier<List<AccountStorage.ReceivedShare>> receivedSharesSupplier) {
        super(owner, "Shamir Group Vault", false);
        this.actions = actions;
        this.receivedSharesSupplier = receivedSharesSupplier;
        setMinimumSize(new Dimension(680, 660));
        setPreferredSize(new Dimension(740, 740));
        buildUi();
        refreshReceivedShares();
        pack();
        setLocationRelativeTo(owner);
    }

    private void buildUi() {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBackground(DarkTheme.BG_PANEL);
        root.setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));

        JPanel header = new JPanel(new BorderLayout(8, 0));
        header.setBackground(DarkTheme.BG_SURFACE);
        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(8, 12, 8, 12)));
        JLabel title = new JLabel(
                "Shamir Group Vault (AES-256-GCM + GF(2^521 - 1) Secret Sharing)");
        title.setFont(DarkTheme.UI_FONT_BOLD);
        title.setForeground(DarkTheme.ACCENT);
        header.add(title, BorderLayout.WEST);

        JButton closeBtn = new JButton("Close");
        DarkTheme.styleButton(closeBtn, DarkTheme.ButtonStyle.SECONDARY);
        closeBtn.addActionListener(e -> dispose());
        header.add(closeBtn, BorderLayout.EAST);
        root.add(header, BorderLayout.NORTH);

        JPanel sections = new JPanel();
        sections.setLayout(new BoxLayout(sections, BoxLayout.Y_AXIS));
        sections.setBackground(DarkTheme.BG_PANEL);
        sections.add(buildCreateSection());
        sections.add(Box.createVerticalStrut(10));
        sections.add(buildReceivedSection());
        sections.add(Box.createVerticalStrut(10));
        sections.add(buildUnlockSection());

        JScrollPane scroll = new JScrollPane(sections);
        scroll.getVerticalScrollBar().setUnitIncrement(14);
        scroll.setBorder(null);
        root.add(scroll, BorderLayout.CENTER);

        setContentPane(root);
    }

    private JPanel buildCreateSection() {
        JPanel card = createSectionCard("1. Create Split-Key Vault");

        JLabel secretLabel = new JLabel("Secret text to encrypt:");
        secretLabel.setForeground(DarkTheme.TEXT_PRIMARY);
        secretLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(secretLabel);
        card.add(Box.createVerticalStrut(4));

        styleMonoArea(secretInput, true);
        JScrollPane secretScroll = new JScrollPane(secretInput);
        secretScroll.setAlignmentX(Component.LEFT_ALIGNMENT);
        secretScroll.setMaximumSize(new Dimension(Integer.MAX_VALUE, 78));
        card.add(secretScroll);
        card.add(Box.createVerticalStrut(6));

        JPanel nkRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        nkRow.setBackground(DarkTheme.BG_SURFACE);
        nkRow.setAlignmentX(Component.LEFT_ALIGNMENT);

        JLabel nLabel = new JLabel("Total shares (N: 2-6):");
        nLabel.setForeground(DarkTheme.TEXT_PRIMARY);
        styleSpinner(totalSpinner);
        JLabel kLabel = new JLabel("Threshold (K: 2-N):");
        kLabel.setForeground(DarkTheme.TEXT_PRIMARY);
        styleSpinner(thresholdSpinner);

        DarkTheme.styleButton(createButton, DarkTheme.ButtonStyle.PRIMARY);
        createButton.addActionListener(e -> onCreateVault());

        nkRow.add(nLabel);
        nkRow.add(totalSpinner);
        nkRow.add(kLabel);
        nkRow.add(thresholdSpinner);
        nkRow.add(createButton);
        card.add(nkRow);
        card.add(Box.createVerticalStrut(4));

        createStatusLabel.setForeground(DarkTheme.DANGER_FG);
        createStatusLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(createStatusLabel);

        createdOutputPanel.setLayout(new BoxLayout(createdOutputPanel, BoxLayout.Y_AXIS));
        createdOutputPanel.setBackground(DarkTheme.BG_SURFACE);
        createdOutputPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        createdOutputPanel.setVisible(false);
        card.add(Box.createVerticalStrut(6));
        card.add(createdOutputPanel);

        return card;
    }

    private JPanel buildReceivedSection() {
        JPanel card = createSectionCard(null);
        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.setBackground(DarkTheme.BG_SURFACE);
        top.setAlignmentX(Component.LEFT_ALIGNMENT);

        receivedHeaderLabel.setFont(DarkTheme.UI_FONT_BOLD);
        receivedHeaderLabel.setForeground(DarkTheme.TEXT_PRIMARY);
        top.add(receivedHeaderLabel, BorderLayout.WEST);

        JButton refreshBtn = new JButton("Refresh");
        DarkTheme.styleButton(refreshBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 10, 3, 10));
        refreshBtn.addActionListener(e -> refreshReceivedShares());
        top.add(refreshBtn, BorderLayout.EAST);

        card.add(top);
        card.add(Box.createVerticalStrut(6));

        receivedListPanel.setLayout(new BoxLayout(receivedListPanel, BoxLayout.Y_AXIS));
        receivedListPanel.setBackground(DarkTheme.BG_SURFACE);
        receivedListPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(receivedListPanel);
        return card;
    }

    private JPanel buildUnlockSection() {
        JPanel card = createSectionCard("3. Unlock Vault");

        JLabel blobLabel = new JLabel("Vault blob (Base64):");
        blobLabel.setForeground(DarkTheme.TEXT_PRIMARY);
        blobLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(blobLabel);
        card.add(Box.createVerticalStrut(4));

        styleMonoArea(unlockBlobArea, true);
        JScrollPane blobScroll = new JScrollPane(unlockBlobArea);
        blobScroll.setAlignmentX(Component.LEFT_ALIGNMENT);
        blobScroll.setMaximumSize(new Dimension(Integer.MAX_VALUE, 64));
        card.add(blobScroll);
        card.add(Box.createVerticalStrut(6));

        JLabel sharesLabel = new JLabel("Shares (one per line, at least K):");
        sharesLabel.setForeground(DarkTheme.TEXT_PRIMARY);
        sharesLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(sharesLabel);
        card.add(Box.createVerticalStrut(4));

        styleMonoArea(unlockSharesArea, true);
        JScrollPane sharesScroll = new JScrollPane(unlockSharesArea);
        sharesScroll.setAlignmentX(Component.LEFT_ALIGNMENT);
        sharesScroll.setMaximumSize(new Dimension(Integer.MAX_VALUE, 90));
        card.add(sharesScroll);
        card.add(Box.createVerticalStrut(6));

        JPanel actionRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        actionRow.setBackground(DarkTheme.BG_SURFACE);
        actionRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        DarkTheme.styleButton(unlockButton, DarkTheme.ButtonStyle.PRIMARY);
        unlockButton.addActionListener(e -> onUnlockVault());
        JButton clearUnlockBtn = new JButton("Clear");
        DarkTheme.styleButton(clearUnlockBtn, DarkTheme.ButtonStyle.SECONDARY);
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

        styleMonoArea(unlockedSecretArea, false);
        unlockedSecretArea.setForeground(DarkTheme.SUCCESS_FG);
        unlockedSecretArea.setVisible(false);
        JScrollPane outScroll = new JScrollPane(unlockedSecretArea);
        outScroll.setAlignmentX(Component.LEFT_ALIGNMENT);
        outScroll.setMaximumSize(new Dimension(Integer.MAX_VALUE, 84));
        card.add(outScroll);

        return card;
    }

    private void onCreateVault() {
        String secretText = secretInput.getText();
        if (secretText == null || secretText.isBlank()) {
            createStatusLabel.setForeground(DarkTheme.DANGER_FG);
            createStatusLabel.setText("Enter secret text to encrypt and split.");
            return;
        }
        int n = ((Number) totalSpinner.getValue()).intValue();
        int k = ((Number) thresholdSpinner.getValue()).intValue();
        if (k < ShamirSecretSharing.MIN_THRESHOLD || n < k || n > ShamirSecretSharing.MAX_SHARES) {
            createStatusLabel.setForeground(DarkTheme.DANGER_FG);
            createStatusLabel.setText("Parameters must satisfy 2 <= K <= N <= 6.");
            return;
        }

        try {
            currentCreatedVault = GroupVault.createVault(secretText, n, k);
            createStatusLabel.setForeground(DarkTheme.SUCCESS_FG);
            createStatusLabel.setText("Created vault " + currentCreatedVault.vaultId()
                    + " (requires " + k + " of " + n + " shares).");
            renderCreatedVaultOutput();
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            createStatusLabel.setForeground(DarkTheme.DANGER_FG);
            createStatusLabel.setText("Failed to create vault: " + ex.getMessage());
        }
    }

    private void renderCreatedVaultOutput() {
        createdOutputPanel.removeAll();
        recipientCombos.clear();
        if (currentCreatedVault == null) {
            createdOutputPanel.setVisible(false);
            return;
        }

        List<EligibleRecipient> eligible = actions.getEligibleRecipients();

        JPanel blobHeader = new JPanel(new BorderLayout(6, 0));
        blobHeader.setBackground(DarkTheme.BG_SURFACE);
        blobHeader.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel blobLbl = new JLabel("Vault Blob (share with group; requires K shares to unlock):");
        blobLbl.setForeground(DarkTheme.TEXT_MUTED);
        JPanel blobBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        blobBtns.setBackground(DarkTheme.BG_SURFACE);
        JButton copyBlobBtn = new JButton("Copy Blob");
        DarkTheme.styleButton(copyBlobBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 8, 2, 8));
        copyBlobBtn.addActionListener(e -> copyToClipboard(currentCreatedVault.vaultBlob(), copyBlobBtn));
        JButton loadBlobBtn = new JButton("Use in Unlock");
        DarkTheme.styleButton(loadBlobBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 8, 2, 8));
        loadBlobBtn.addActionListener(e -> unlockBlobArea.setText(currentCreatedVault.vaultBlob()));
        blobBtns.add(copyBlobBtn);
        blobBtns.add(loadBlobBtn);
        blobHeader.add(blobLbl, BorderLayout.WEST);
        blobHeader.add(blobBtns, BorderLayout.EAST);
        createdOutputPanel.add(blobHeader);

        JTextArea blobBox = new JTextArea(currentCreatedVault.vaultBlob(), 2, 40);
        styleMonoArea(blobBox, false);
        JScrollPane blobScroll = new JScrollPane(blobBox);
        blobScroll.setAlignmentX(Component.LEFT_ALIGNMENT);
        blobScroll.setMaximumSize(new Dimension(Integer.MAX_VALUE, 56));
        createdOutputPanel.add(blobScroll);
        createdOutputPanel.add(Box.createVerticalStrut(6));

        List<String> shares = currentCreatedVault.shares();
        for (int i = 0; i < shares.size(); i++) {
            int shareIndex = i + 1;
            String share = shares.get(i);

            JPanel shareRow = new JPanel(new BorderLayout(6, 4));
            shareRow.setBackground(DarkTheme.BG_PRIMARY);
            shareRow.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                    BorderFactory.createEmptyBorder(5, 8, 5, 8)));
            shareRow.setAlignmentX(Component.LEFT_ALIGNMENT);

            JPanel top = new JPanel(new BorderLayout(6, 0));
            top.setBackground(DarkTheme.BG_PRIMARY);
            JLabel idxLbl = new JLabel("Share " + shareIndex + " of " + currentCreatedVault.total());
            idxLbl.setForeground(DarkTheme.TEXT_PRIMARY);
            idxLbl.setFont(DarkTheme.UI_FONT_BOLD);
            top.add(idxLbl, BorderLayout.WEST);

            JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
            controls.setBackground(DarkTheme.BG_PRIMARY);

            JComboBox<String> recipientCombo = new JComboBox<>();
            recipientCombo.setBackground(DarkTheme.BG_SURFACE);
            recipientCombo.setForeground(DarkTheme.TEXT_PRIMARY);
            recipientCombo.addItem(eligible.isEmpty() ? "(No online pinned peers)" : "(Select recipient)");
            for (EligibleRecipient r : eligible) {
                recipientCombo.addItem(r.username());
            }
            if (i < eligible.size()) {
                recipientCombo.setSelectedIndex(i + 1);
            }
            recipientCombos.add(recipientCombo);

            JButton copyShareBtn = new JButton("Copy");
            DarkTheme.styleButton(copyShareBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 8, 2, 8));
            copyShareBtn.addActionListener(e -> copyToClipboard(share, copyShareBtn));

            controls.add(recipientCombo);
            controls.add(copyShareBtn);
            top.add(controls, BorderLayout.EAST);
            shareRow.add(top, BorderLayout.NORTH);

            JTextField shareField = new JTextField(share);
            shareField.setEditable(false);
            shareField.setFont(DarkTheme.MONO_FONT);
            shareField.setBackground(DarkTheme.BG_SURFACE);
            shareField.setForeground(DarkTheme.TEXT_PRIMARY);
            shareField.setBorder(BorderFactory.createEmptyBorder(3, 6, 3, 6));
            shareRow.add(shareField, BorderLayout.CENTER);

            createdOutputPanel.add(shareRow);
            createdOutputPanel.add(Box.createVerticalStrut(4));
        }

        JPanel sendBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        sendBar.setBackground(DarkTheme.BG_SURFACE);
        sendBar.setAlignmentX(Component.LEFT_ALIGNMENT);
        JButton sendBtn = new JButton("Send Assigned Key-Share Envelopes");
        DarkTheme.styleButton(sendBtn, DarkTheme.ButtonStyle.PRIMARY);
        sendBtn.setEnabled(!eligible.isEmpty());
        JLabel sendStatus = new JLabel(eligible.isEmpty()
                ? "Connect & exchange keys with peers to send encrypted key-share envelopes."
                : "Each assigned share is wrapped for ONE recipient only.");
        sendStatus.setForeground(DarkTheme.TEXT_MUTED);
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
            sendStatus.setForeground(DarkTheme.DANGER_FG);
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
                sendStatus.setForeground(DarkTheme.DANGER_FG);
                sendStatus.setText("No key-share envelopes sent (recipients offline or blocked).");
            } else {
                sendStatus.setForeground(DarkTheme.SUCCESS_FG);
                sendStatus.setText("Sent encrypted key-share to: " + String.join(", ", sentTo));
            }
        } catch (Exception ex) {
            sendStatus.setForeground(DarkTheme.DANGER_FG);
            sendStatus.setText("Send failed: " + ex.getMessage());
        }
    }

    public void refreshReceivedShares() {
        List<AccountStorage.ReceivedShare> items = receivedSharesSupplier.get();
        receivedHeaderLabel.setText("2. Received Shares (" + items.size() + ")");
        receivedListPanel.removeAll();

        if (items.isEmpty()) {
            JLabel empty = new JLabel("No encrypted key-share envelopes received yet.");
            empty.setForeground(DarkTheme.TEXT_MUTED);
            empty.setAlignmentX(Component.LEFT_ALIGNMENT);
            receivedListPanel.add(empty);
        } else {
            for (AccountStorage.ReceivedShare item : items) {
                JPanel row = new JPanel(new BorderLayout(6, 4));
                row.setBackground(DarkTheme.BG_PRIMARY);
                row.setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                        BorderFactory.createEmptyBorder(5, 8, 5, 8)));
                row.setAlignmentX(Component.LEFT_ALIGNMENT);

                JPanel top = new JPanel(new BorderLayout(6, 0));
                top.setBackground(DarkTheme.BG_PRIMARY);
                JLabel meta = new JLabel("Vault " + item.vaultId() + " | from " + item.from()
                        + " (" + item.shareIndex() + "/" + item.total()
                        + ", threshold " + item.threshold() + ")");
                meta.setForeground(DarkTheme.TEXT_PRIMARY);
                top.add(meta, BorderLayout.WEST);

                JPanel btns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
                btns.setBackground(DarkTheme.BG_PRIMARY);
                JButton copyBtn = new JButton("Copy");
                DarkTheme.styleButton(copyBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 8, 2, 8));
                copyBtn.addActionListener(e -> copyToClipboard(item.share(), copyBtn));
                JButton appendBtn = new JButton("Add to Unlock");
                DarkTheme.styleButton(appendBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 8, 2, 8));
                appendBtn.addActionListener(e -> appendShareToUnlock(item.share()));
                btns.add(copyBtn);
                btns.add(appendBtn);
                top.add(btns, BorderLayout.EAST);
                row.add(top, BorderLayout.NORTH);

                JTextField shareField = new JTextField(item.share());
                shareField.setEditable(false);
                shareField.setFont(DarkTheme.MONO_FONT);
                shareField.setBackground(DarkTheme.BG_SURFACE);
                shareField.setForeground(DarkTheme.TEXT_PRIMARY);
                shareField.setBorder(BorderFactory.createEmptyBorder(3, 6, 3, 6));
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
        String blob = unlockBlobArea.getText().trim();
        if (blob.isEmpty()) {
            unlockStatusLabel.setForeground(DarkTheme.DANGER_FG);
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
            unlockStatusLabel.setForeground(DarkTheme.DANGER_FG);
            unlockStatusLabel.setText("Provide at least " + ShamirSecretSharing.MIN_THRESHOLD + " shares.");
            return;
        }

        String recovered = GroupVault.openVault(blob, shares);
        if (recovered == null) {
            unlockedSecretArea.setText("");
            unlockedSecretArea.setVisible(false);
            unlockStatusLabel.setForeground(DarkTheme.DANGER_FG);
            unlockStatusLabel.setText(
                    "Unlock failed: fewer than K shares, wrong shares, or tampered vault blob.");
        } else {
            unlockStatusLabel.setForeground(DarkTheme.SUCCESS_FG);
            unlockStatusLabel.setText("Vault unlocked successfully.");
            unlockedSecretArea.setText(recovered);
            unlockedSecretArea.setVisible(true);
        }
        revalidate();
    }

    private static JPanel createSectionCard(String title) {
        JPanel card = new JPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setBackground(DarkTheme.BG_SURFACE);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(10, 12, 10, 12)));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        if (title != null) {
            JLabel header = new JLabel(title);
            header.setFont(DarkTheme.UI_FONT_BOLD);
            header.setForeground(DarkTheme.TEXT_PRIMARY);
            header.setAlignmentX(Component.LEFT_ALIGNMENT);
            card.add(header);
            card.add(Box.createVerticalStrut(6));
        }
        return card;
    }

    private static void styleMonoArea(JTextArea area, boolean editable) {
        area.setEditable(editable);
        area.setLineWrap(true);
        area.setWrapStyleWord(false);
        area.setFont(DarkTheme.MONO_FONT);
        area.setBackground(DarkTheme.BG_PRIMARY);
        area.setForeground(DarkTheme.TEXT_PRIMARY);
        area.setCaretColor(DarkTheme.TEXT_PRIMARY);
        area.setBorder(BorderFactory.createEmptyBorder(5, 7, 5, 7));
    }

    private static void styleSpinner(JSpinner spinner) {
        spinner.setPreferredSize(new Dimension(54, 26));
        if (spinner.getEditor() instanceof JSpinner.DefaultEditor editor) {
            editor.getTextField().setBackground(DarkTheme.BG_PRIMARY);
            editor.getTextField().setForeground(DarkTheme.TEXT_PRIMARY);
            editor.getTextField().setCaretColor(DarkTheme.TEXT_PRIMARY);
        }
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
