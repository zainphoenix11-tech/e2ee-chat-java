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

/**
 * Reusable Swing panel rendering a {@link Fingerprint}: 4 groups of 4 hex characters, 6 color
 * blocks, and 6 words from the fixed 64-word list (no emoji).
 */
public final class FingerprintPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    public FingerprintPanel(Fingerprint fingerprint, boolean compact) {
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setBackground(DarkTheme.BG_PRIMARY);
        setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(compact ? 6 : 10, compact ? 8 : 12,
                        compact ? 6 : 10, compact ? 8 : 12)));

        if (fingerprint == null) {
            JLabel missing = new JLabel("No fingerprint available");
            missing.setForeground(DarkTheme.TEXT_MUTED);
            add(missing);
            return;
        }

        // 1. 4 groups of 4 hex characters.
        JPanel hexRow = new JPanel(new FlowLayout(FlowLayout.LEFT, compact ? 6 : 10, 0));
        hexRow.setBackground(DarkTheme.BG_PRIMARY);
        hexRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        Font hexFont = new Font(Font.MONOSPACED, Font.BOLD, compact ? 13 : 16);
        for (String group : fingerprint.groups()) {
            JLabel lbl = new JLabel(group);
            lbl.setFont(hexFont);
            lbl.setForeground(DarkTheme.TEXT_PRIMARY);
            lbl.setOpaque(true);
            lbl.setBackground(DarkTheme.BG_SURFACE);
            lbl.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                    BorderFactory.createEmptyBorder(3, 6, 3, 6)));
            hexRow.add(lbl);
        }
        add(hexRow);
        add(Box.createVerticalStrut(compact ? 6 : 8));

        // 2. 6 color blocks.
        JPanel colorRow = new JPanel(new FlowLayout(FlowLayout.LEFT, compact ? 5 : 8, 0));
        colorRow.setBackground(DarkTheme.BG_PRIMARY);
        colorRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        int blockSize = compact ? 18 : 26;
        for (Color color : fingerprint.colors()) {
            JPanel swatch = new JPanel();
            swatch.setOpaque(true);
            swatch.setBackground(color);
            swatch.setPreferredSize(new Dimension(blockSize, blockSize));
            swatch.setMinimumSize(new Dimension(blockSize, blockSize));
            swatch.setMaximumSize(new Dimension(blockSize, blockSize));
            swatch.setBorder(BorderFactory.createLineBorder(DarkTheme.BORDER, 1));
            colorRow.add(swatch);
        }
        add(colorRow);
        add(Box.createVerticalStrut(compact ? 6 : 8));

        // 3. 6 words from the fixed 64-word list.
        JPanel wordRow = new JPanel(new FlowLayout(FlowLayout.LEFT, compact ? 5 : 8, 2));
        wordRow.setBackground(DarkTheme.BG_PRIMARY);
        wordRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        Font wordFont = new Font(Font.MONOSPACED, Font.BOLD, compact ? 11 : 12);
        for (String word : fingerprint.words()) {
            JLabel wordLabel = new JLabel(word);
            wordLabel.setFont(wordFont);
            wordLabel.setForeground(DarkTheme.ACCENT);
            wordLabel.setOpaque(true);
            wordLabel.setBackground(DarkTheme.BG_SURFACE);
            wordLabel.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                    BorderFactory.createEmptyBorder(2, 6, 2, 6)));
            wordRow.add(wordLabel);
        }
        add(wordRow);
    }
}
