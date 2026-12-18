package com.e2ee.client.ui;

import com.e2ee.client.EphemeralMessageManager;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.text.AttributeSet;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.awt.AlphaComposite;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.HeadlessException;
import java.awt.Insets;
import java.awt.RenderingHints;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.geom.Arc2D;
import java.awt.geom.Ellipse2D;
import java.awt.geom.RoundRectangle2D;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.function.Consumer;

/**
 * {@link JTextPane} transcript and message renderer supporting modern animated rounded bubbles,
 * deterministic avatar badges, circular ephemeral countdown rings, and syntax-highlighted code
 * cards with line numbers and a rounded Copy button.
 *
 * <p>All text segments and code tokens are inserted directly as plain text (never HTML), preventing
 * markup injection.
 */
public final class CodeMessagePane extends JTextPane {

    private static final long serialVersionUID = 1L;
    private static final int MAX_VISIBLE_CODE_LINES = 18;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private interface TranscriptItem {
    }

    private record SystemItem(long ts, String text) implements TranscriptItem {
    }

    private static final class ChatItem implements TranscriptItem {
        final long ts;
        final String sender;
        final boolean own;
        final String persistentText;
        final EphemeralMessageManager.EphemeralEntry ephemeralEntry;
        final long totalTtlMs;
        float animProgress;
        CountdownRingBadge countdownBadge;
        MessageBubbleRow rowComponent;

        ChatItem(
                long ts,
                String sender,
                boolean own,
                String persistentText,
                EphemeralMessageManager.EphemeralEntry ephemeralEntry,
                boolean animate) {
            this.ts = ts;
            this.sender = sender;
            this.own = own;
            this.persistentText = persistentText;
            this.ephemeralEntry = ephemeralEntry;
            this.totalTtlMs = ephemeralEntry != null
                    ? Math.max(1L, ephemeralEntry.expiresAt() - ephemeralEntry.ts())
                    : 0L;
            this.animProgress = animate ? 0f : 1f;
        }

        String resolveText() {
            if (ephemeralEntry != null) {
                return ephemeralEntry.decodeText();
            }
            return persistentText == null ? "" : persistentText;
        }
    }

    /**
     * Circular painted countdown ring + crisp label for self-destructing ephemeral messages.
     */
    private static final class CountdownRingBadge extends JPanel {
        private static final long serialVersionUID = 1L;
        private final long totalTtlMs;
        private long remainingMs;
        private final JLabel textLabel = new JLabel();

        CountdownRingBadge(EphemeralMessageManager.EphemeralEntry entry, long nowMs) {
            this.totalTtlMs = Math.max(1L, entry.expiresAt() - entry.ts());
            this.remainingMs = Math.max(0L, entry.expiresAt() - nowMs);
            setOpaque(false);
            setLayout(new BorderLayout(6, 0));
            setBorder(BorderFactory.createEmptyBorder(2, 24, 2, 8));

            textLabel.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
            update(entry, nowMs);
            add(textLabel, BorderLayout.CENTER);
        }

        void update(EphemeralMessageManager.EphemeralEntry entry, long nowMs) {
            this.remainingMs = Math.max(0L, entry.expiresAt() - nowMs);
            textLabel.setText(formatCountdownBadge(entry, nowMs));
            ThemePalette p = ThemeManager.current();
            textLabel.setForeground(p.warningFg);
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            ThemePalette p = ThemeManager.current();
            int w = getWidth();
            int h = getHeight();
            if (w <= 0 || h <= 0) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                RoundRectangle2D.Float pill = new RoundRectangle2D.Float(
                        0.5f, 0.5f, w - 1f, h - 1f, h - 1f, h - 1f);
                g2.setColor(p.warningBg);
                g2.fill(pill);
                g2.setStroke(new BasicStroke(1f));
                g2.setColor(p.warningBorder);
                g2.draw(pill);

                int ringSize = 13;
                int rx = 6;
                int ry = (h - ringSize) / 2;
                g2.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                g2.setColor(ModernUi.withAlpha(p.warningBorder, 65));
                g2.draw(new Ellipse2D.Float(rx, ry, ringSize, ringSize));

                float fraction = Math.max(0f, Math.min(1f, (float) remainingMs / (float) totalTtlMs));
                if (fraction > 0f) {
                    if (!p.countdownStart.equals(p.countdownEnd)) {
                        g2.setPaint(new GradientPaint(
                                rx, ry, p.countdownStart,
                                rx + ringSize, ry + ringSize, p.countdownEnd));
                    } else {
                        g2.setColor(p.countdownStart);
                    }
                    g2.draw(new Arc2D.Float(
                            rx, ry, ringSize, ringSize, 90f, -360f * fraction, Arc2D.OPEN));
                }
            } finally {
                g2.dispose();
            }
            super.paintComponent(g);
        }
    }

    /**
     * Embedded card rendering one syntax-highlighted code snippet with line numbers and a Copy button.
     */
    public static final class CodeBlockPanel extends JPanel {

        private static final long serialVersionUID = 1L;

        private final CodeDetector.Language language;
        private final String code;
        private final JButton copyButton = new JButton("Copy");
        private final JTextPane codePane;
        private final JScrollPane codeScroll;
        private final JPanel headerPanel;
        private final JLabel langLabel;
        private final int lineCount;
        private final int headerHeight;

        CodeBlockPanel(
                CodeDetector.Language language,
                String code,
                SimpleAttributeSet lineNumStyle,
                SimpleAttributeSet keywordStyle,
                SimpleAttributeSet stringStyle,
                SimpleAttributeSet commentStyle,
                SimpleAttributeSet numberStyle,
                SimpleAttributeSet plainStyle,
                Consumer<String> copyHandler) {
            this.language = language;
            this.code = code;

            ThemePalette p = ThemeManager.current();
            setLayout(new BorderLayout());
            setOpaque(false);
            setBorder(BorderFactory.createEmptyBorder(2, 2, 2, 2));
            setAlignmentX(Component.LEFT_ALIGNMENT);
            setAlignmentY(0.85f);

            this.headerPanel = new JPanel(new BorderLayout(8, 0));
            headerPanel.setBackground(p.codeHeaderBg);
            headerPanel.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 1, 0, p.codeBorder),
                    BorderFactory.createEmptyBorder(5, 10, 5, 8)));

            this.langLabel = new JLabel(language.displayLabel());
            langLabel.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11.5f));
            langLabel.setForeground(p.textMuted);
            headerPanel.add(langLabel, BorderLayout.WEST);

            ModernUi.styleButton(
                    copyButton, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 10, 3, 10), 8);
            copyButton.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11.5f));
            copyButton.addActionListener(e -> {
                copyHandler.accept(code);
                copyButton.setText("Copied");
                Timer resetTimer = new Timer(1600, evt -> copyButton.setText("Copy"));
                resetTimer.setRepeats(false);
                resetTimer.start();
            });
            headerPanel.add(copyButton, BorderLayout.EAST);
            add(headerPanel, BorderLayout.NORTH);
            this.headerHeight = Math.max(30, headerPanel.getPreferredSize().height);

            this.codePane = new JTextPane() {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean getScrollableTracksViewportWidth() {
                    return false;
                }
            };
            codePane.setEditable(false);
            codePane.setBackground(p.codeBg);
            codePane.setForeground(p.codeText);
            codePane.setFont(DarkTheme.MONO_FONT);
            codePane.setCaretColor(p.codeText);
            codePane.setSelectionColor(p.primaryStart);
            codePane.setSelectedTextColor(p.selectionForeground());
            codePane.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));

            List<SyntaxTokenizer.Token> tokens = SyntaxTokenizer.tokenize(code, language);
            List<List<SyntaxTokenizer.Token>> lines = SyntaxTokenizer.splitLines(tokens);
            this.lineCount = Math.max(1, lines.size());

            int gutterDigits = Math.max(2, String.valueOf(lineCount).length());
            StyledDocument doc = codePane.getStyledDocument();
            try {
                for (int idx = 0; idx < lines.size(); idx++) {
                    String lineNo = String.format("%" + gutterDigits + "d | ", idx + 1);
                    doc.insertString(doc.getLength(), lineNo, lineNumStyle);
                    List<SyntaxTokenizer.Token> lineTokens = lines.get(idx);
                    for (SyntaxTokenizer.Token tok : lineTokens) {
                        AttributeSet style = switch (tok.type()) {
                            case KEYWORD -> keywordStyle;
                            case STRING -> stringStyle;
                            case COMMENT -> commentStyle;
                            case NUMBER -> numberStyle;
                            case PLAIN -> plainStyle;
                        };
                        doc.insertString(doc.getLength(), tok.value(), style);
                    }
                    if (idx + 1 < lines.size()) {
                        doc.insertString(doc.getLength(), "\n", plainStyle);
                    }
                }
            } catch (BadLocationException ignored) {
                // StyledDocument append at end cannot fail.
            }

            this.codeScroll = new JScrollPane(codePane);
            codeScroll.setBorder(BorderFactory.createEmptyBorder());
            codeScroll.setBackground(p.codeBg);
            codeScroll.getViewport().setBackground(p.codeBg);
            ModernUi.styleScrollBar(codeScroll.getVerticalScrollBar());
            ModernUi.styleScrollBar(codeScroll.getHorizontalScrollBar());
            add(codeScroll, BorderLayout.CENTER);
        }

        @Override
        protected void paintComponent(Graphics g) {
            ThemePalette p = ThemeManager.current();
            int w = getWidth();
            int h = getHeight();
            if (w <= 0 || h <= 0) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                RoundRectangle2D.Float rect = new RoundRectangle2D.Float(0.5f, 0.5f, w - 1f, h - 1f, 10, 10);
                g2.setColor(p.codeBg);
                g2.fill(rect);
                g2.setStroke(new BasicStroke(1f));
                if (p.ambientStyle == ThemePalette.AmbientStyle.SUNSET_CORAL) {
                    g2.setPaint(new GradientPaint(0, 0, ModernUi.withAlpha(p.primaryStart, 130),
                            w, h, ModernUi.withAlpha(p.accentHighlight, 130)));
                } else {
                    g2.setColor(p.codeBorder);
                }
                g2.draw(rect);
            } finally {
                g2.dispose();
            }
        }

        public CodeDetector.Language getLanguage() {
            return language;
        }

        public String getCode() {
            return code;
        }

        public JButton getCopyButton() {
            return copyButton;
        }

        public JTextPane getCodePane() {
            return codePane;
        }

        void updateWidth(int availableWidth) {
            int targetWidth = Math.max(260, availableWidth);
            FontMetrics fm = codePane.getFontMetrics(DarkTheme.MONO_FONT);
            int lineHeight = Math.max(16, fm.getHeight());
            int visibleLines = Math.min(lineCount, MAX_VISIBLE_CODE_LINES);
            int bodyHeight = visibleLines * lineHeight + 20;
            if (codePane.getPreferredSize().width > targetWidth - 8) {
                bodyHeight += 14;
            }
            Dimension dim = new Dimension(targetWidth, headerHeight + bodyHeight + 6);
            setPreferredSize(dim);
            setMaximumSize(new Dimension(targetWidth, dim.height));
            setMinimumSize(new Dimension(Math.min(260, targetWidth), dim.height));
            revalidate();
        }
    }

    /**
     * Full-width row hosting a left-aligned (peer) or right-aligned (own) rounded message bubble
     * with avatar badge and slide-up + fade-in entrance animation.
     */
    private final class MessageBubbleRow extends JPanel {
        private static final long serialVersionUID = 1L;
        private final ChatItem item;
        private final JPanel bubbleCard;
        private final List<CodeBlockPanel> embeddedCodeCards = new ArrayList<>();
        private final List<JTextArea> embeddedTextAreas = new ArrayList<>();
        private int lastBubbleWidth = 460;

        MessageBubbleRow(ChatItem item, long nowMs) {
            this.item = item;
            setOpaque(false);
            setLayout(new BorderLayout());
            setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));

            String avatarName = stripYouSuffix(item.sender);
            ModernUi.AvatarBadge avatar = new ModernUi.AvatarBadge(avatarName, 26, false, false);

            this.bubbleCard = new JPanel() {
                private static final long serialVersionUID = 1L;

                @Override
                protected void paintComponent(Graphics g) {
                    ThemePalette p = ThemeManager.current();
                    int w = getWidth();
                    int h = getHeight();
                    if (w <= 2 || h <= 2) {
                        return;
                    }
                    Graphics2D g2 = (Graphics2D) g.create();
                    try {
                        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                        int pad = p.hasWarmDropShadow() ? 2 : 0;
                        float cw = w - pad * 2f - 1f;
                        float ch = h - pad * 2f - 1f;
                        if (p.hasWarmDropShadow()) {
                            g2.setColor(ModernUi.withAlpha(p.cardShadowColor, 18));
                            g2.fill(new RoundRectangle2D.Float(pad, pad + 2f, cw, ch, 14, 14));
                        }
                        RoundRectangle2D.Float card = new RoundRectangle2D.Float(pad, pad, cw, ch, 14, 14);
                        Color bg = item.own ? p.ownBubbleBg : p.peerBubbleBg;
                        Color bd = item.own ? p.ownBubbleBorder : p.peerBubbleBorder;
                        g2.setColor(p.hasAmbientOrbs() ? ModernUi.withAlpha(bg, 236) : bg);
                        g2.fill(card);
                        g2.setStroke(new BasicStroke(1f));
                        g2.setColor(bd);
                        g2.draw(card);
                    } finally {
                        g2.dispose();
                    }
                }
            };
            bubbleCard.setOpaque(false);
            bubbleCard.setLayout(new BoxLayout(bubbleCard, BoxLayout.Y_AXIS));
            bubbleCard.setBorder(BorderFactory.createEmptyBorder(9, 13, 9, 13));

            ThemePalette p = ThemeManager.current();
            JPanel metaRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 7, 0));
            metaRow.setOpaque(false);
            metaRow.setAlignmentX(Component.LEFT_ALIGNMENT);

            JLabel senderLbl = new JLabel(item.sender);
            senderLbl.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(12.5f));
            senderLbl.setForeground(item.own ? p.ownSenderColor : p.peerSenderColor);
            metaRow.add(senderLbl);

            JLabel timeLbl = new JLabel(TIME_FMT.format(Instant.ofEpochMilli(item.ts)));
            timeLbl.setFont(DarkTheme.MONO_FONT.deriveFont(11f));
            timeLbl.setForeground(p.textMuted);
            metaRow.add(timeLbl);

            if (item.ephemeralEntry != null) {
                CountdownRingBadge badge = new CountdownRingBadge(item.ephemeralEntry, nowMs);
                item.countdownBadge = badge;
                metaRow.add(badge);
            }

            bubbleCard.add(metaRow);
            bubbleCard.add(Box.createVerticalStrut(4));

            List<CodeDetector.Segment> segments = CodeDetector.detect(item.resolveText());
            for (int i = 0; i < segments.size(); i++) {
                CodeDetector.Segment seg = segments.get(i);
                if (seg instanceof CodeDetector.TextSegment textSeg) {
                    String content = textSeg.content().stripTrailing();
                    if (!content.isEmpty()) {
                        JTextArea area = new JTextArea(content);
                        area.setEditable(false);
                        area.setOpaque(false);
                        area.setLineWrap(true);
                        area.setWrapStyleWord(true);
                        area.setFont(DarkTheme.UI_FONT);
                        area.setForeground(p.textPrimary);
                        area.setSelectionColor(p.primaryStart);
                        area.setSelectedTextColor(p.selectionForeground());
                        area.setBorder(BorderFactory.createEmptyBorder(1, 0, 1, 0));
                        area.setAlignmentX(Component.LEFT_ALIGNMENT);
                        embeddedTextAreas.add(area);
                        bubbleCard.add(area);
                    }
                } else if (seg instanceof CodeDetector.CodeSegment codeSeg) {
                    if (i > 0) {
                        bubbleCard.add(Box.createVerticalStrut(4));
                    }
                    CodeBlockPanel codeCard = new CodeBlockPanel(
                            codeSeg.language(),
                            codeSeg.code(),
                            lineNumStyle,
                            keywordStyle,
                            stringStyle,
                            commentStyle,
                            numberStyle,
                            plainCodeStyle,
                            copyHandler);
                    embeddedCodeCards.add(codeCard);
                    codeBlocks.add(codeCard);
                    bubbleCard.add(codeCard);
                    if (i + 1 < segments.size()) {
                        bubbleCard.add(Box.createVerticalStrut(4));
                    }
                }
            }

            JPanel alignedCluster = new JPanel(new BorderLayout(8, 0));
            alignedCluster.setOpaque(false);
            JPanel avatarWrap = new JPanel(new BorderLayout());
            avatarWrap.setOpaque(false);
            avatarWrap.add(avatar, BorderLayout.NORTH);
            if (item.own) {
                alignedCluster.add(bubbleCard, BorderLayout.CENTER);
                alignedCluster.add(avatarWrap, BorderLayout.EAST);
                add(alignedCluster, BorderLayout.EAST);
            } else {
                alignedCluster.add(avatarWrap, BorderLayout.WEST);
                alignedCluster.add(bubbleCard, BorderLayout.CENTER);
                add(alignedCluster, BorderLayout.WEST);
            }

            updateRowWidth(computeRowWidth());
        }

        void updateRowWidth(int rowWidth) {
            int maxBubbleW = Math.max(280, (int) (rowWidth * 0.78));
            this.lastBubbleWidth = maxBubbleW;
            int innerW = Math.max(240, maxBubbleW - 36);
            for (JTextArea area : embeddedTextAreas) {
                area.setSize(new Dimension(innerW, Short.MAX_VALUE));
                Dimension pref = area.getPreferredSize();
                int clampedW = Math.min(innerW, Math.max(120, pref.width + 6));
                area.setPreferredSize(new Dimension(embeddedCodeCards.isEmpty() ? clampedW : innerW, pref.height));
                area.setMaximumSize(new Dimension(innerW, pref.height + 8));
            }
            for (CodeBlockPanel card : embeddedCodeCards) {
                card.updateWidth(innerW);
            }
            bubbleCard.setMaximumSize(new Dimension(maxBubbleW, Integer.MAX_VALUE));
            bubbleCard.revalidate();

            Dimension clusterPref = bubbleCard.getPreferredSize();
            int totalH = Math.max(38, clusterPref.height + 10);
            Dimension rowDim = new Dimension(rowWidth, totalH);
            setPreferredSize(rowDim);
            setMaximumSize(new Dimension(rowWidth, totalH));
            setMinimumSize(new Dimension(Math.min(300, rowWidth), totalH));
            revalidate();
        }

        @Override
        public void paint(Graphics g) {
            if (item.animProgress >= 0.999f) {
                super.paint(g);
                return;
            }
            float eased = ModernUi.easeOutCubic(item.animProgress);
            int yOffset = Math.round((1f - eased) * 12f);
            float alpha = Math.max(0.08f, Math.min(1f, 0.12f + 0.88f * eased));
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setComposite(AlphaComposite.getInstance(AlphaComposite.SRC_OVER, alpha));
                g2.translate(0, yOffset);
                super.paint(g2);
            } finally {
                g2.dispose();
            }
        }
    }

    private final List<TranscriptItem> items = new ArrayList<>();
    private final List<CodeBlockPanel> codeBlocks = new ArrayList<>();
    private final List<MessageBubbleRow> bubbleRows = new ArrayList<>();
    private Consumer<String> copyHandler = CodeMessagePane::copyToSystemClipboard;
    private boolean transparentBackdrop = false;

    private final SimpleAttributeSet timestampStyle = new SimpleAttributeSet();
    private final SimpleAttributeSet systemStyle = new SimpleAttributeSet();
    private final SimpleAttributeSet ownSenderStyle = new SimpleAttributeSet();
    private final SimpleAttributeSet peerSenderStyle = new SimpleAttributeSet();
    private final SimpleAttributeSet bodyTextStyle = new SimpleAttributeSet();
    private final SimpleAttributeSet lineNumStyle = new SimpleAttributeSet();
    private final SimpleAttributeSet keywordStyle = new SimpleAttributeSet();
    private final SimpleAttributeSet stringStyle = new SimpleAttributeSet();
    private final SimpleAttributeSet commentStyle = new SimpleAttributeSet();
    private final SimpleAttributeSet numberStyle = new SimpleAttributeSet();
    private final SimpleAttributeSet plainCodeStyle = new SimpleAttributeSet();

    private final Timer entranceTimer;
    private Runnable themeUnsub;

    public CodeMessagePane() {
        setEditable(false);
        ThemePalette p = ThemeManager.current();
        setBackground(p.canvasBg);
        setForeground(p.textPrimary);
        setCaretColor(p.textPrimary);
        setFont(DarkTheme.UI_FONT);
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        initStyles();

        entranceTimer = new Timer(16, e -> stepEntranceAnimations());
        entranceTimer.setCoalesce(true);

        addComponentListener(new ComponentAdapter() {
            @Override
            public void componentResized(ComponentEvent e) {
                resizeEmbeddedComponents();
            }
        });
    }

    public void setTransparentBackdrop(boolean transparent) {
        this.transparentBackdrop = transparent;
        setOpaque(!transparent);
        repaint();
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
        if (entranceTimer.isRunning()) {
            entranceTimer.stop();
        }
        if (themeUnsub != null) {
            themeUnsub.run();
            themeUnsub = null;
        }
        super.removeNotify();
    }

    private void applyTheme(ThemePalette p) {
        if (!transparentBackdrop) {
            setBackground(p.canvasBg);
        }
        setForeground(p.textPrimary);
        setCaretColor(p.textPrimary);
        initStyles();
        rebuildDocument(System.currentTimeMillis());
    }

    @Override
    public boolean getScrollableTracksViewportWidth() {
        return true;
    }

    public void setCopyHandler(Consumer<String> copyHandler) {
        this.copyHandler = copyHandler == null ? CodeMessagePane::copyToSystemClipboard : copyHandler;
    }

    public List<CodeBlockPanel> getCodeBlocks() {
        return Collections.unmodifiableList(codeBlocks);
    }

    public int getTranscriptItemCount() {
        return items.size();
    }

    public void clearTranscript() {
        if (entranceTimer.isRunning()) {
            entranceTimer.stop();
        }
        items.clear();
        codeBlocks.clear();
        bubbleRows.clear();
        setText("");
    }

    /**
     * Replaces the transcript with a single rendered message (primarily for standalone rendering or
     * unit testing).
     */
    public void setMessageContent(String text) {
        clearTranscript();
        appendChatMessage(System.currentTimeMillis(), "preview", false, text == null ? "" : text);
    }

    public void appendSystem(String text) {
        appendSystem(System.currentTimeMillis(), text);
    }

    public void appendSystem(long ts, String text) {
        SystemItem item = new SystemItem(ts, text == null ? "" : text);
        items.add(item);
        renderItem(item, System.currentTimeMillis());
        scrollToBottom();
    }

    public void appendChatMessage(long ts, String sender, boolean own, String text) {
        boolean animate = isShowing();
        ChatItem item = new ChatItem(ts, sender, own, text == null ? "" : text, null, animate);
        items.add(item);
        renderItem(item, System.currentTimeMillis());
        if (animate && !entranceTimer.isRunning()) {
            entranceTimer.start();
        }
        scrollToBottom();
    }

    public void appendEphemeralChatMessage(
            EphemeralMessageManager.EphemeralEntry entry, long nowMs) {
        if (entry == null || entry.isWiped() || entry.isExpired(nowMs)) {
            return;
        }
        String label = entry.own() ? entry.from() + " (you)" : entry.from();
        boolean animate = isShowing();
        ChatItem item = new ChatItem(entry.ts(), label, entry.own(), null, entry, animate);
        items.add(item);
        renderItem(item, nowMs);
        if (animate && !entranceTimer.isRunning()) {
            entranceTimer.start();
        }
        scrollToBottom();
    }

    public void updateEphemeralCountdowns(long nowMs) {
        for (TranscriptItem item : items) {
            if (item instanceof ChatItem chat
                    && chat.ephemeralEntry != null
                    && chat.countdownBadge != null) {
                chat.countdownBadge.update(chat.ephemeralEntry, nowMs);
            }
        }
    }

    /**
     * Removes expired ephemeral items from the transcript and refreshes the {@link StyledDocument}
     * only when at least one item was removed.
     */
    public int removeExpiredEphemeralMessages(long nowMs) {
        int removed = 0;
        Iterator<TranscriptItem> it = items.iterator();
        while (it.hasNext()) {
            TranscriptItem item = it.next();
            if (item instanceof ChatItem chat && chat.ephemeralEntry != null) {
                if (chat.ephemeralEntry.isWiped() || chat.ephemeralEntry.isExpired(nowMs)) {
                    chat.ephemeralEntry.wipe();
                    it.remove();
                    removed++;
                }
            }
        }
        if (removed > 0) {
            rebuildDocument(nowMs);
        }
        return removed;
    }

    private void stepEntranceAnimations() {
        if (!isShowing()) {
            for (TranscriptItem raw : items) {
                if (raw instanceof ChatItem chat) {
                    chat.animProgress = 1f;
                }
            }
            entranceTimer.stop();
            return;
        }
        boolean anyActive = false;
        for (TranscriptItem raw : items) {
            if (raw instanceof ChatItem chat && chat.animProgress < 1f) {
                chat.animProgress = Math.min(1f, chat.animProgress + 0.11f);
                if (chat.rowComponent != null) {
                    chat.rowComponent.repaint();
                }
                if (chat.animProgress < 1f) {
                    anyActive = true;
                }
            }
        }
        if (!anyActive) {
            entranceTimer.stop();
        }
    }

    private void rebuildDocument(long nowMs) {
        codeBlocks.clear();
        bubbleRows.clear();
        setText("");
        for (TranscriptItem item : items) {
            if (item instanceof ChatItem chat) {
                chat.animProgress = 1f;
            }
            renderItem(item, nowMs);
        }
        revalidate();
        repaint();
    }

    private void renderItem(TranscriptItem rawItem, long nowMs) {
        StyledDocument doc = getStyledDocument();
        try {
            if (rawItem instanceof SystemItem sys) {
                String time = TIME_FMT.format(Instant.ofEpochMilli(sys.ts()));
                doc.insertString(doc.getLength(), "[" + time + "] ", timestampStyle);
                doc.insertString(doc.getLength(), "* " + sys.text() + "\n", systemStyle);
                return;
            }
            if (rawItem instanceof ChatItem chat) {
                MessageBubbleRow row = new MessageBubbleRow(chat, nowMs);
                chat.rowComponent = row;
                bubbleRows.add(row);
                insertInlineComponent(doc, row);
                doc.insertString(doc.getLength(), "\n", bodyTextStyle);
            }
        } catch (BadLocationException ignored) {
            // Appending at doc.getLength() cannot throw BadLocationException.
        }
    }

    private void insertInlineComponent(StyledDocument doc, Component component)
            throws BadLocationException {
        SimpleAttributeSet attrs = new SimpleAttributeSet();
        StyleConstants.setComponent(attrs, component);
        doc.insertString(doc.getLength(), " ", attrs);
    }

    private static String formatCountdownBadge(
            EphemeralMessageManager.EphemeralEntry entry, long nowMs) {
        return "Self-destructs in "
                + EphemeralMessageManager.formatCountdown(entry.expiresAt(), nowMs);
    }

    private int computeRowWidth() {
        int width = getWidth();
        if (width <= 0) {
            return 560;
        }
        return Math.max(320, width - 26);
    }

    private void resizeEmbeddedComponents() {
        int width = computeRowWidth();
        for (MessageBubbleRow row : bubbleRows) {
            row.updateRowWidth(width);
        }
    }

    private void scrollToBottom() {
        SwingUtilities.invokeLater(() -> {
            int len = getDocument().getLength();
            setCaretPosition(len);
        });
    }

    private void initStyles() {
        ThemePalette p = ThemeManager.current();

        StyleConstants.setFontFamily(timestampStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(timestampStyle, 11);
        StyleConstants.setForeground(timestampStyle, p.textMuted);

        StyleConstants.setFontFamily(systemStyle, DarkTheme.UI_FONT.getFamily());
        StyleConstants.setFontSize(systemStyle, 12);
        StyleConstants.setItalic(systemStyle, true);
        StyleConstants.setForeground(systemStyle, p.textMuted);

        StyleConstants.setFontFamily(ownSenderStyle, DarkTheme.UI_FONT_BOLD.getFamily());
        StyleConstants.setFontSize(ownSenderStyle, 13);
        StyleConstants.setBold(ownSenderStyle, true);
        StyleConstants.setForeground(ownSenderStyle, p.ownSenderColor);

        StyleConstants.setFontFamily(peerSenderStyle, DarkTheme.UI_FONT_BOLD.getFamily());
        StyleConstants.setFontSize(peerSenderStyle, 13);
        StyleConstants.setBold(peerSenderStyle, true);
        StyleConstants.setForeground(peerSenderStyle, p.peerSenderColor);

        StyleConstants.setFontFamily(bodyTextStyle, DarkTheme.UI_FONT.getFamily());
        StyleConstants.setFontSize(bodyTextStyle, 13);
        StyleConstants.setForeground(bodyTextStyle, p.textPrimary);

        StyleConstants.setFontFamily(lineNumStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(lineNumStyle, 13);
        StyleConstants.setForeground(lineNumStyle, p.codeLineNum);

        StyleConstants.setFontFamily(keywordStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(keywordStyle, 13);
        StyleConstants.setBold(keywordStyle, true);
        StyleConstants.setForeground(keywordStyle, p.tokKeyword);

        StyleConstants.setFontFamily(stringStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(stringStyle, 13);
        StyleConstants.setForeground(stringStyle, p.tokString);

        StyleConstants.setFontFamily(commentStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(commentStyle, 13);
        StyleConstants.setItalic(commentStyle, true);
        StyleConstants.setForeground(commentStyle, p.tokComment);

        StyleConstants.setFontFamily(numberStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(numberStyle, 13);
        StyleConstants.setForeground(numberStyle, p.tokNumber);

        StyleConstants.setFontFamily(plainCodeStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(plainCodeStyle, 13);
        StyleConstants.setForeground(plainCodeStyle, p.codeText);
    }

    private static String stripYouSuffix(String sender) {
        if (sender == null) {
            return "?";
        }
        if (sender.endsWith(" (you)")) {
            return sender.substring(0, sender.length() - " (you)".length());
        }
        return sender;
    }

    private static void copyToSystemClipboard(String text) {
        try {
            Toolkit.getDefaultToolkit()
                    .getSystemClipboard()
                    .setContents(new StringSelection(text), null);
        } catch (HeadlessException | IllegalStateException ignored) {
            // Clipboard may be unavailable in headless test environments.
        }
    }
}
