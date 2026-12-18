package com.e2ee.client.ui;

import com.e2ee.crypto.Fingerprint;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.RenderingHints;
import java.awt.geom.RoundRectangle2D;
import java.util.ArrayList;
import java.util.List;

/**
 * Reusable Swing panel rendering a {@link Fingerprint}: 4 groups of 4 hex characters, 6 color
 * blocks, and 6 words from the fixed 64-word list (no emoji).
 */
public final class FingerprintPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private final List<JLabel> hexLabels = new ArrayList<>();
    private final List<JLabel> wordLabels = new ArrayList<>();
    private JLabel missingLabel;
    private Runnable themeUnsub;

    public FingerprintPanel(Fingerprint fingerprint, boolean compact) {
        ThemePalette p = ThemeManager.current();
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setOpaque(true);
        setBackground(p.inputBg);
        setBorder(new ModernUi.RoundedInputBorder(
                new Insets(compact ? 8 : 10, compact ? 10 : 12, compact ? 8 : 10, compact ? 10 : 12),
                12, null));

        if (fingerprint == null) {
            missingLabel = new JLabel("No fingerprint available");
            missingLabel.setForeground(p.textMuted);
            add(missingLabel);
            return;
        }

        // 1. 4 groups of 4 hex characters.
        JPanel hexRow = new JPanel(new FlowLayout(FlowLayout.LEFT, compact ? 6 : 10, 0));
        hexRow.setOpaque(false);
        hexRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        Font hexFont = new Font(Font.MONOSPACED, Font.BOLD, compact ? 13 : 16);
        for (String group : fingerprint.groups()) {
            JLabel lbl = new JLabel(group);
            lbl.setFont(hexFont);
            lbl.setOpaque(true);
            hexLabels.add(lbl);
            hexRow.add(lbl);
        }
        add(hexRow);
        add(Box.createVerticalStrut(compact ? 6 : 8));

        // 2. 6 color blocks.
        JPanel colorRow = new JPanel(new FlowLayout(FlowLayout.LEFT, compact ? 5 : 8, 0));
        colorRow.setOpaque(false);
        colorRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        int blockSize = compact ? 18 : 26;
        for (Color color : fingerprint.colors()) {
            JPanel swatch = new JPanel() {
                private static final long serialVersionUID = 1L;

                @Override
                protected void paintComponent(Graphics g) {
                    ThemePalette cur = ThemeManager.current();
                    Graphics2D g2 = (Graphics2D) g.create();
                    try {
                        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                        RoundRectangle2D.Float rect = new RoundRectangle2D.Float(
                                0.5f, 0.5f, getWidth() - 1f, getHeight() - 1f, 6, 6);
                        g2.setColor(color);
                        g2.fill(rect);
                        g2.setColor(cur.border);
                        g2.draw(rect);
                    } finally {
                        g2.dispose();
                    }
                }
            };
            swatch.setOpaque(false);
            swatch.setPreferredSize(new Dimension(blockSize, blockSize));
            swatch.setMinimumSize(new Dimension(blockSize, blockSize));
            swatch.setMaximumSize(new Dimension(blockSize, blockSize));
            colorRow.add(swatch);
        }
        add(colorRow);
        add(Box.createVerticalStrut(compact ? 6 : 8));

        // 3. 6 words from the fixed 64-word list.
        JPanel wordRow = new JPanel(new FlowLayout(FlowLayout.LEFT, compact ? 5 : 8, 2));
        wordRow.setOpaque(false);
        wordRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        Font wordFont = new Font(Font.MONOSPACED, Font.BOLD, compact ? 11 : 12);
        for (String word : fingerprint.words()) {
            JLabel wordLabel = new JLabel(word);
            wordLabel.setFont(wordFont);
            wordLabel.setOpaque(true);
            wordLabels.add(wordLabel);
            wordRow.add(wordLabel);
        }
        add(wordRow);
        applyTheme(p);
    }

    @Override
    public void addNotify() {
        super.addNotify();
        if (themeUnsub == null) {
            themeUnsub = ThemeManager.onThemeChanged(this::applyTheme);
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

    private void applyTheme(ThemePalette p) {
        setBackground(p.inputBg);
        if (missingLabel != null) {
            missingLabel.setForeground(p.textMuted);
        }
        for (JLabel lbl : hexLabels) {
            lbl.setForeground(p.textPrimary);
            lbl.setBackground(p.surfaceBg);
            lbl.setBorder(new ModernUi.RoundedInputBorder(new Insets(3, 7, 3, 7), 8, null));
        }
        for (JLabel lbl : wordLabels) {
            lbl.setForeground(p.accentHighlight);
            lbl.setBackground(p.surfaceBg);
            lbl.setBorder(new ModernUi.RoundedInputBorder(new Insets(2, 7, 2, 7), 8, null));
        }
        repaint();
    }
}
