package com.e2ee.client.ui;

import com.e2ee.crypto.Fingerprint;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridLayout;

/**
 * Out-of-band key verification dialog per peer (Spec 3.3).
 * Works both for normal peers (with "Mark as verified" and verified badge) and for blocked
 * peers whose keys changed (displaying OLD vs NEW fingerprints with "Accept new key" and
 * "Keep old key").
 */
public final class VerifyPeerDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    public interface Actions {
        void onMarkVerified(String peerId);

        void onAcceptNewKey(String peerId);

        void onKeepOldKey(String peerId);
    }

    private final String peerId;
    private final JLabel badgeLabel = new JLabel();
    private JButton markVerifiedButton;

    public VerifyPeerDialog(
            JFrame owner,
            String peerId,
            String displayName,
            Fingerprint currentFingerprint,
            Fingerprint pendingNewFingerprint,
            boolean isVerified,
            boolean isBlocked,
            Actions actions) {
        super(owner, "Verify Peer - " + displayName, true);
        this.peerId = peerId;
        setMinimumSize(new Dimension(isBlocked && pendingNewFingerprint != null ? 680 : 520, 320));
        buildUi(displayName, currentFingerprint, pendingNewFingerprint, isVerified, isBlocked, actions);
        pack();
        setLocationRelativeTo(owner);
    }

    private void buildUi(
            String displayName,
            Fingerprint currentFingerprint,
            Fingerprint pendingNewFingerprint,
            boolean initialVerified,
            boolean isBlocked,
            Actions actions) {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBackground(DarkTheme.BG_PANEL);
        root.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        // Header: Peer name + verification/blocked badge.
        JPanel header = new JPanel(new BorderLayout(10, 0));
        header.setBackground(DarkTheme.BG_SURFACE);
        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(8, 12, 8, 12)));

        JLabel title = new JLabel("Verify " + displayName + " (" + peerId + ")");
        title.setFont(DarkTheme.UI_FONT_BOLD);
        title.setForeground(DarkTheme.TEXT_PRIMARY);

        badgeLabel.setOpaque(true);
        badgeLabel.setFont(DarkTheme.UI_FONT_BOLD);
        applyBadgeState(initialVerified, isBlocked);

        header.add(title, BorderLayout.WEST);
        header.add(badgeLabel, BorderLayout.EAST);
        root.add(header, BorderLayout.NORTH);

        // Body: either key-change side-by-side comparison (blocked) or single fingerprint view.
        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        body.setBackground(DarkTheme.BG_PANEL);

        boolean showComparison = isBlocked && pendingNewFingerprint != null;
        String explanationText = showComparison
                ? displayName + "'s public keys changed since you first pinned them (possible MITM "
                        + "interception or a new client session). Messages to and from " + displayName
                        + " are BLOCKED until you decide. Compare both fingerprints with "
                        + displayName + " over a separate channel (call or in person)."
                : "Compare this safety fingerprint with " + displayName + " over a DIFFERENT channel "
                        + "(voice call or in person). If the 4 hex groups, 6 color blocks, and "
                        + "6 words match on both screens, nobody is intercepting your chat.";

        JTextArea explanation = new JTextArea(explanationText);
        explanation.setEditable(false);
        explanation.setLineWrap(true);
        explanation.setWrapStyleWord(true);
        explanation.setFocusable(false);
        explanation.setBackground(DarkTheme.BG_PANEL);
        explanation.setForeground(showComparison ? DarkTheme.DANGER_FG : DarkTheme.TEXT_MUTED);
        explanation.setFont(DarkTheme.UI_FONT);
        explanation.setBorder(BorderFactory.createEmptyBorder(0, 2, 8, 2));
        explanation.setAlignmentX(Component.LEFT_ALIGNMENT);
        body.add(explanation);

        if (showComparison) {
            JPanel compareGrid = new JPanel(new GridLayout(1, 2, 10, 0));
            compareGrid.setBackground(DarkTheme.BG_PANEL);
            compareGrid.setAlignmentX(Component.LEFT_ALIGNMENT);

            compareGrid.add(buildLabeledFingerprintCard("OLD fingerprint (trusted)", currentFingerprint, false));
            compareGrid.add(buildLabeledFingerprintCard("NEW fingerprint (received)", pendingNewFingerprint, true));
            body.add(compareGrid);
        } else {
            FingerprintPanel fpPanel = new FingerprintPanel(currentFingerprint, false);
            fpPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
            body.add(fpPanel);
        }
        body.add(Box.createVerticalGlue());
        root.add(body, BorderLayout.CENTER);

        // Footer actions.
        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setBackground(DarkTheme.BG_PANEL);

        if (showComparison) {
            JButton keepOldBtn = new JButton("Keep old key");
            DarkTheme.styleButton(keepOldBtn, DarkTheme.ButtonStyle.SECONDARY);
            keepOldBtn.addActionListener(e -> {
                actions.onKeepOldKey(peerId);
                dispose();
            });
            JButton acceptNewBtn = new JButton("Accept new key");
            DarkTheme.styleButton(acceptNewBtn, DarkTheme.ButtonStyle.DANGER);
            acceptNewBtn.addActionListener(e -> {
                actions.onAcceptNewKey(peerId);
                dispose();
            });
            footer.add(keepOldBtn);
            footer.add(acceptNewBtn);
        } else {
            markVerifiedButton = new JButton(initialVerified ? "Verified" : "Mark as verified");
            markVerifiedButton.setEnabled(!initialVerified && currentFingerprint != null);
            DarkTheme.styleButton(markVerifiedButton, DarkTheme.ButtonStyle.PRIMARY);
            markVerifiedButton.addActionListener(e -> {
                actions.onMarkVerified(peerId);
                applyBadgeState(true, false);
                markVerifiedButton.setText("Verified");
                markVerifiedButton.setEnabled(false);
            });
            footer.add(markVerifiedButton);
        }

        JButton closeBtn = new JButton("Close");
        DarkTheme.styleButton(closeBtn, DarkTheme.ButtonStyle.SECONDARY);
        closeBtn.addActionListener(e -> dispose());
        footer.add(closeBtn);

        root.add(footer, BorderLayout.SOUTH);
        setContentPane(root);
    }

    private JPanel buildLabeledFingerprintCard(String title, Fingerprint fp, boolean highlightDanger) {
        JPanel card = new JPanel(new BorderLayout(0, 6));
        card.setBackground(highlightDanger ? DarkTheme.DANGER_BG : DarkTheme.BG_SURFACE);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(highlightDanger ? DarkTheme.DANGER : DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(8, 8, 8, 8)));

        JLabel header = new JLabel(title);
        header.setFont(DarkTheme.UI_FONT_BOLD);
        header.setForeground(highlightDanger ? DarkTheme.DANGER_FG : DarkTheme.TEXT_PRIMARY);
        card.add(header, BorderLayout.NORTH);
        card.add(new FingerprintPanel(fp, true), BorderLayout.CENTER);
        return card;
    }

    private void applyBadgeState(boolean verified, boolean blocked) {
        if (blocked) {
            badgeLabel.setText("Key changed (BLOCKED)");
            badgeLabel.setBackground(DarkTheme.DANGER_BG);
            badgeLabel.setForeground(DarkTheme.DANGER_FG);
            badgeLabel.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(DarkTheme.DANGER, 1),
                    BorderFactory.createEmptyBorder(3, 8, 3, 8)));
        } else if (verified) {
            badgeLabel.setText("Verified");
            badgeLabel.setBackground(DarkTheme.SUCCESS_BG);
            badgeLabel.setForeground(DarkTheme.SUCCESS_FG);
            badgeLabel.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(DarkTheme.SUCCESS_FG, 1),
                    BorderFactory.createEmptyBorder(3, 8, 3, 8)));
        } else {
            badgeLabel.setText("Not verified");
            badgeLabel.setBackground(DarkTheme.BG_PRIMARY);
            badgeLabel.setForeground(DarkTheme.TEXT_MUTED);
            badgeLabel.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                    BorderFactory.createEmptyBorder(3, 8, 3, 8)));
        }
    }
}
