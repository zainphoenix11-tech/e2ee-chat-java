package com.e2ee.client.ui;

import com.e2ee.crypto.Fingerprint;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.GridLayout;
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

    public KeyChangeBanner(Actions actions) {
        this.actions = actions;
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setBackground(DarkTheme.BG_PANEL);
        setVisible(false);
    }

    public void setAlerts(List<AlertEntry> alerts) {
        removeAll();
        if (alerts == null || alerts.isEmpty()) {
            setVisible(false);
            revalidate();
            repaint();
            return;
        }

        for (int i = 0; i < alerts.size(); i++) {
            if (i > 0) {
                add(Box.createVerticalStrut(6));
            }
            add(buildAlertCard(alerts.get(i)));
        }
        setVisible(true);
        revalidate();
        repaint();
    }

    private JPanel buildAlertCard(AlertEntry alert) {
        JPanel card = new JPanel(new BorderLayout(8, 8));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setBackground(DarkTheme.DANGER_BG);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.DANGER, 2),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));

        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.setBackground(DarkTheme.DANGER_BG);

        JLabel headline = new JLabel(
                "SECURITY WARNING: " + alert.displayName() + " (" + alert.userId()
                        + ")'s keys changed! Peer is BLOCKED (no encryption to them, all incoming dropped).");
        headline.setFont(DarkTheme.UI_FONT_BOLD);
        headline.setForeground(DarkTheme.DANGER_FG);
        top.add(headline, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttons.setBackground(DarkTheme.DANGER_BG);

        JButton verifyBtn = new JButton("Verify...");
        DarkTheme.styleButton(verifyBtn, DarkTheme.ButtonStyle.SECONDARY);
        verifyBtn.addActionListener(e -> actions.onVerifyPeer(alert.userId()));

        JButton keepOldBtn = new JButton("Keep old key");
        DarkTheme.styleButton(keepOldBtn, DarkTheme.ButtonStyle.SECONDARY);
        keepOldBtn.addActionListener(e -> actions.onKeepOldKey(alert.userId()));

        JButton acceptNewBtn = new JButton("Accept new key");
        DarkTheme.styleButton(acceptNewBtn, DarkTheme.ButtonStyle.DANGER);
        acceptNewBtn.addActionListener(e -> actions.onAcceptNewKey(alert.userId()));

        buttons.add(verifyBtn);
        buttons.add(keepOldBtn);
        buttons.add(acceptNewBtn);
        top.add(buttons, BorderLayout.EAST);
        card.add(top, BorderLayout.NORTH);

        JPanel compare = new JPanel(new GridLayout(1, 2, 10, 0));
        compare.setBackground(DarkTheme.DANGER_BG);
        compare.add(buildFingerprintBox("OLD fingerprint", alert.oldFingerprint()));
        compare.add(buildFingerprintBox("NEW fingerprint", alert.newFingerprint()));
        card.add(compare, BorderLayout.CENTER);

        return card;
    }

    private JPanel buildFingerprintBox(String label, Fingerprint fp) {
        JPanel box = new JPanel(new BorderLayout(0, 4));
        box.setBackground(DarkTheme.BG_SURFACE);
        box.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(6, 8, 6, 8)));

        JLabel lbl = new JLabel(label);
        lbl.setFont(DarkTheme.UI_FONT_BOLD);
        lbl.setForeground(DarkTheme.TEXT_PRIMARY);
        box.add(lbl, BorderLayout.NORTH);
        box.add(new FingerprintPanel(fp, true), BorderLayout.CENTER);
        return box;
    }
}
