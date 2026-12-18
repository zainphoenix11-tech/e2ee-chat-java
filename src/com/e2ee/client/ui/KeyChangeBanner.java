package com.e2ee.client.ui;

import com.e2ee.crypto.Fingerprint;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.awt.geom.RoundRectangle2D;
import java.util.List;

/**
 * Red MITM warning banner shown whenever one or more peers announce different public keys.
 * Displays OLD and NEW safety fingerprints side by side with "Accept new key" and "Keep old key".
 */
public final class KeyChangeBanner extends JPanel {

    private static final long serialVersionUID = 1L;

    public record AlertEntry(
            String userId,
            String displayName,
            Fingerprint oldFingerprint,
            Fingerprint newFingerprint) {
    }

    public interface Actions {
        void onAcceptNewKey(String peerId);

        void onKeepOldKey(String peerId);

        void onVerifyPeer(String peerId);
    }

    private final Actions actions;
    private List<AlertEntry> lastAlerts = List.of();
    private Runnable themeUnsub;

    public KeyChangeBanner(Actions actions) {
        this.actions = actions;
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setOpaque(false);
        setVisible(false);
    }

    @Override
    public void addNotify() {
        super.addNotify();
        if (themeUnsub == null) {
            themeUnsub = ThemeManager.onThemeChanged(p -> setAlerts(lastAlerts));
        }
    }

    @Override
    public void removeNotify() {
        if (themeUnsub != null) {
            themeUnsub.run();
            themeUnsub = null;
        }
        super.removeNotify();
    }

    public void setAlerts(List<AlertEntry> alerts) {
        this.lastAlerts = alerts == null ? List.of() : List.copyOf(alerts);
        removeAll();
        if (lastAlerts.isEmpty()) {
            setVisible(false);
            revalidate();
            repaint();
            return;
        }

        for (int i = 0; i < lastAlerts.size(); i++) {
            if (i > 0) {
                add(Box.createVerticalStrut(6));
            }
            add(buildAlertCard(lastAlerts.get(i)));
        }
        setVisible(true);
        revalidate();
        repaint();
    }

    private JPanel buildAlertCard(AlertEntry alert) {
        ThemePalette p = ThemeManager.current();
        JPanel card = new JPanel(new BorderLayout(8, 8)) {
            private static final long serialVersionUID = 1L;

            @Override
            protected void paintComponent(Graphics g) {
                ThemePalette cur = ThemeManager.current();
                Graphics2D g2 = (Graphics2D) g.create();
                try {
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    RoundRectangle2D.Float rect = new RoundRectangle2D.Float(
                            1f, 1f, getWidth() - 2f, getHeight() - 2f, 12, 12);
                    g2.setColor(cur.dangerBg);
                    g2.fill(rect);
                    g2.setStroke(new BasicStroke(1.6f));
                    g2.setColor(cur.dangerColor);
                    g2.draw(rect);
                } finally {
                    g2.dispose();
                }
            }
        };
        card.setOpaque(false);
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));

        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.setOpaque(false);

        JLabel headline = new JLabel(
                "SECURITY WARNING: " + alert.displayName() + " (" + alert.userId()
                        + ")'s keys changed! Peer is BLOCKED (no encryption to them, all incoming dropped).");
        headline.setFont(DarkTheme.UI_FONT_BOLD);
        headline.setForeground(p.dangerFg);
        top.add(headline, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttons.setOpaque(false);

        JButton verifyBtn = new JButton("Verify...");
        ModernUi.styleButton(verifyBtn, DarkTheme.ButtonStyle.SECONDARY);
        verifyBtn.addActionListener(e -> actions.onVerifyPeer(alert.userId()));

        JButton keepOldBtn = new JButton("Keep old key");
        ModernUi.styleButton(keepOldBtn, DarkTheme.ButtonStyle.SECONDARY);
        keepOldBtn.addActionListener(e -> actions.onKeepOldKey(alert.userId()));

        JButton acceptNewBtn = new JButton("Accept new key");
        ModernUi.styleButton(acceptNewBtn, DarkTheme.ButtonStyle.DANGER);
        acceptNewBtn.addActionListener(e -> actions.onAcceptNewKey(alert.userId()));

        buttons.add(verifyBtn);
        buttons.add(keepOldBtn);
        buttons.add(acceptNewBtn);
        top.add(buttons, BorderLayout.EAST);
        card.add(top, BorderLayout.NORTH);

        JPanel compare = new JPanel(new GridLayout(1, 2, 10, 0));
        compare.setOpaque(false);
        compare.add(buildFingerprintBox("OLD fingerprint", alert.oldFingerprint()));
        compare.add(buildFingerprintBox("NEW fingerprint", alert.newFingerprint()));
        card.add(compare, BorderLayout.CENTER);

        return card;
    }

    private JPanel buildFingerprintBox(String label, Fingerprint fp) {
        ThemePalette p = ThemeManager.current();
        ModernUi.ModernCardPanel box = new ModernUi.ModernCardPanel(10, true);
        box.setLayout(new BorderLayout(0, 6));
        box.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));

        JLabel lbl = new JLabel(label);
        lbl.setFont(DarkTheme.UI_FONT_BOLD);
        lbl.setForeground(p.textPrimary);
        box.add(lbl, BorderLayout.NORTH);
        box.add(new FingerprintPanel(fp, true), BorderLayout.CENTER);
        return box;
    }
}
