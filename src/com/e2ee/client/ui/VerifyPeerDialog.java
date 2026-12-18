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
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.awt.geom.RoundRectangle2D;

/**
 * Out-of-band key verification dialog per peer (Spec 3.3).
 */
public final class VerifyPeerDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    public interface Actions {
        void onMarkVerified(String peerId);

        void onAcceptNewKey(String peerId);

        void onKeepOldKey(String peerId);
    }

    private final String peerId;
    private final ModernUi.PillBadge badgeLabel =
            new ModernUi.PillBadge("", ModernUi.PillBadge.Tone.NEUTRAL, false);
    private JButton markVerifiedButton;
    private JPanel rootPanel;
    private JLabel titleLabel;
    private JTextArea explanationArea;
    private JLabel oldCardLabel;
    private JLabel newCardLabel;
    private boolean showComparison;
    private Runnable themeUnsub;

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
        setMinimumSize(new Dimension(isBlocked && pendingNewFingerprint != null ? 700 : 540, 340));
        buildUi(displayName, currentFingerprint, pendingNewFingerprint, isVerified, isBlocked, actions);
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

    private void buildUi(
            String displayName,
            Fingerprint currentFingerprint,
            Fingerprint pendingNewFingerprint,
            boolean initialVerified,
            boolean isBlocked,
            Actions actions) {
        rootPanel = new JPanel(new BorderLayout(10, 12));
        rootPanel.setBorder(BorderFactory.createEmptyBorder(16, 18, 16, 18));

        ModernUi.ModernCardPanel header = new ModernUi.ModernCardPanel(12, true);
        header.setLayout(new BorderLayout(10, 0));
        header.setBorder(BorderFactory.createEmptyBorder(10, 14, 10, 14));

        titleLabel = new JLabel("Verify " + displayName + " (" + peerId + ")");
        titleLabel.setFont(DarkTheme.UI_FONT_BOLD);

        applyBadgeState(initialVerified, isBlocked);

        header.add(titleLabel, BorderLayout.WEST);
        header.add(badgeLabel, BorderLayout.EAST);
        rootPanel.add(header, BorderLayout.NORTH);

        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        body.setOpaque(false);

        showComparison = isBlocked && pendingNewFingerprint != null;
        String explanationText = showComparison
                ? displayName + "'s public keys changed since you first pinned them (possible MITM "
                        + "interception or a new client session). Messages to and from " + displayName
                        + " are BLOCKED until you decide. Compare both fingerprints with "
                        + displayName + " over a separate channel (call or in person)."
                : "Compare this safety fingerprint with " + displayName + " over a DIFFERENT channel "
                        + "(voice call or in person). If the 4 hex groups, 6 color blocks, and "
                        + "6 words match on both screens, nobody is intercepting your chat.";

        explanationArea = new JTextArea(explanationText);
        explanationArea.setEditable(false);
        explanationArea.setLineWrap(true);
        explanationArea.setWrapStyleWord(true);
        explanationArea.setFocusable(false);
        explanationArea.setOpaque(false);
        explanationArea.setFont(DarkTheme.UI_FONT);
        explanationArea.setBorder(BorderFactory.createEmptyBorder(0, 2, 10, 2));
        explanationArea.setAlignmentX(Component.LEFT_ALIGNMENT);
        body.add(explanationArea);

        if (showComparison) {
            JPanel compareGrid = new JPanel(new GridLayout(1, 2, 10, 0));
            compareGrid.setOpaque(false);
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
        rootPanel.add(body, BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setOpaque(false);

        if (showComparison) {
            JButton keepOldBtn = new JButton("Keep old key");
            ModernUi.styleButton(keepOldBtn, DarkTheme.ButtonStyle.SECONDARY);
            keepOldBtn.addActionListener(e -> {
                actions.onKeepOldKey(peerId);
                dispose();
            });
            JButton acceptNewBtn = new JButton("Accept new key");
            ModernUi.styleButton(acceptNewBtn, DarkTheme.ButtonStyle.DANGER);
            acceptNewBtn.addActionListener(e -> {
                actions.onAcceptNewKey(peerId);
                dispose();
            });
            footer.add(keepOldBtn);
            footer.add(acceptNewBtn);
        } else {
            markVerifiedButton = new JButton(initialVerified ? "Verified" : "Mark as verified");
            markVerifiedButton.setEnabled(!initialVerified && currentFingerprint != null);
            ModernUi.styleButton(markVerifiedButton, DarkTheme.ButtonStyle.PRIMARY);
            markVerifiedButton.addActionListener(e -> {
                actions.onMarkVerified(peerId);
                applyBadgeState(true, false);
                markVerifiedButton.setText("Verified");
                markVerifiedButton.setEnabled(false);
            });
            footer.add(markVerifiedButton);
        }

        JButton closeBtn = new JButton("Close");
        ModernUi.styleButton(closeBtn, DarkTheme.ButtonStyle.SECONDARY);
        closeBtn.addActionListener(e -> dispose());
        footer.add(closeBtn);

        rootPanel.add(footer, BorderLayout.SOUTH);
        setContentPane(rootPanel);
    }

    private JPanel buildLabeledFingerprintCard(String title, Fingerprint fp, boolean highlightDanger) {
        JPanel card = new JPanel(new BorderLayout(0, 6)) {
            private static final long serialVersionUID = 1L;

            @Override
            protected void paintComponent(Graphics g) {
                ThemePalette p = ThemeManager.current();
                Graphics2D g2 = (Graphics2D) g.create();
                try {
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    RoundRectangle2D.Float rect = new RoundRectangle2D.Float(
                            0.75f, 0.75f, getWidth() - 1.5f, getHeight() - 1.5f, 12, 12);
                    g2.setColor(highlightDanger ? p.dangerBg : p.surfaceBg);
                    g2.fill(rect);
                    g2.setStroke(new BasicStroke(1.2f));
                    g2.setColor(highlightDanger ? p.dangerColor : p.border);
                    g2.draw(rect);
                } finally {
                    g2.dispose();
                }
            }
        };
        card.setOpaque(false);
        card.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JLabel header = new JLabel(title);
        header.setFont(DarkTheme.UI_FONT_BOLD);
        if (highlightDanger) {
            newCardLabel = header;
        } else {
            oldCardLabel = header;
        }
        card.add(header, BorderLayout.NORTH);
        card.add(new FingerprintPanel(fp, true), BorderLayout.CENTER);
        return card;
    }

    private void applyBadgeState(boolean verified, boolean blocked) {
        if (blocked) {
            badgeLabel.setText("Key changed (BLOCKED)");
            badgeLabel.setTone(ModernUi.PillBadge.Tone.DANGER);
            badgeLabel.setShowDot(false);
        } else if (verified) {
            badgeLabel.setText("Verified");
            badgeLabel.setTone(ModernUi.PillBadge.Tone.SUCCESS);
            badgeLabel.setShowDot(true);
        } else {
            badgeLabel.setText("Not verified");
            badgeLabel.setTone(ModernUi.PillBadge.Tone.NEUTRAL);
            badgeLabel.setShowDot(false);
        }
    }

    private void applyTheme(ThemePalette p) {
        if (rootPanel != null) {
            rootPanel.setBackground(p.canvasBg);
        }
        if (titleLabel != null) {
            titleLabel.setForeground(p.textPrimary);
        }
        if (explanationArea != null) {
            explanationArea.setForeground(showComparison ? p.dangerFg : p.textMuted);
        }
        if (oldCardLabel != null) {
            oldCardLabel.setForeground(p.textPrimary);
        }
        if (newCardLabel != null) {
            newCardLabel.setForeground(p.dangerFg);
        }
        repaint();
    }
}
