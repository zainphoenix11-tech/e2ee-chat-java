package com.e2ee.client.ui;

import com.e2ee.client.EphemeralMessageManager;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.text.AttributeSet;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FontMetrics;
import java.awt.HeadlessException;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.function.Consumer;

/**
 * {@link JTextPane} transcript and message renderer supporting fenced/unfenced code snippets with
 * line numbers, scratch-built syntax highlighting, a Copy button, and removable self-destructing
 * messages (Specs 3.1 &amp; 4.1).
 *
 * <p>All text segments and code tokens are inserted directly into {@link StyledDocument} as plain
 * character runs (never HTML), preventing markup injection.
 */
public final class CodeMessagePane extends JTextPane {

    private static final long serialVersionUID = 1L;
    private static final int MAX_VISIBLE_CODE_LINES = 18;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private static final Color CODE_BG = new Color(0x13, 0x16, 0x1C);
    private static final Color CODE_HEADER_BG = new Color(0x22, 0x26, 0x30);
    private static final Color TOK_KEYWORD_FG = new Color(0x7D, 0xD3, 0xFC);
    private static final Color TOK_STRING_FG = new Color(0x86, 0xEF, 0xAC);
    private static final Color TOK_COMMENT_FG = new Color(0x9A, 0xA2, 0xB2);
    private static final Color TOK_NUMBER_FG = new Color(0xFC, 0xD3, 0x4D);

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
        JLabel countdownLabel;

        ChatItem(
                long ts,
                String sender,
                boolean own,
                String persistentText,
                EphemeralMessageManager.EphemeralEntry ephemeralEntry) {
            this.ts = ts;
            this.sender = sender;
            this.own = own;
            this.persistentText = persistentText;
            this.ephemeralEntry = ephemeralEntry;
        }

        String resolveText() {
            if (ephemeralEntry != null) {
                return ephemeralEntry.decodeText();
            }
            return persistentText == null ? "" : persistentText;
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

            setLayout(new BorderLayout());
            setBackground(CODE_BG);
            setBorder(BorderFactory.createLineBorder(DarkTheme.BORDER, 1));
            setAlignmentY(0.85f);

            JPanel header = new JPanel(new BorderLayout(8, 0));
            header.setBackground(CODE_HEADER_BG);
            header.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 1, 0, DarkTheme.BORDER),
                    BorderFactory.createEmptyBorder(4, 8, 4, 8)));

            JLabel langLabel = new JLabel(language.displayLabel());
            langLabel.setFont(DarkTheme.UI_FONT_BOLD);
            langLabel.setForeground(DarkTheme.TEXT_MUTED);
            header.add(langLabel, BorderLayout.WEST);

            DarkTheme.styleButton(
                    copyButton, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 10, 2, 10));
            copyButton.addActionListener(e -> {
                copyHandler.accept(code);
                copyButton.setText("Copied");
                Timer resetTimer = new Timer(1600, evt -> copyButton.setText("Copy"));
                resetTimer.setRepeats(false);
                resetTimer.start();
            });
            header.add(copyButton, BorderLayout.EAST);
            add(header, BorderLayout.NORTH);
            this.headerHeight = Math.max(28, header.getPreferredSize().height);

            this.codePane = new JTextPane() {
                private static final long serialVersionUID = 1L;

                @Override
                public boolean getScrollableTracksViewportWidth() {
                    return false;
                }
            };
            codePane.setEditable(false);
            codePane.setBackground(CODE_BG);
            codePane.setForeground(DarkTheme.TEXT_PRIMARY);
            codePane.setFont(DarkTheme.MONO_FONT);
            codePane.setCaretColor(DarkTheme.TEXT_PRIMARY);
            codePane.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));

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
            codeScroll.setBackground(CODE_BG);
            codeScroll.getViewport().setBackground(CODE_BG);
            add(codeScroll, BorderLayout.CENTER);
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
            int targetWidth = Math.max(320, availableWidth);
            FontMetrics fm = codePane.getFontMetrics(DarkTheme.MONO_FONT);
            int lineHeight = Math.max(16, fm.getHeight());
            int visibleLines = Math.min(lineCount, MAX_VISIBLE_CODE_LINES);
            int bodyHeight = visibleLines * lineHeight + 16;
            if (codePane.getPreferredSize().width > targetWidth - 8) {
                bodyHeight += 14;
            }
            Dimension dim = new Dimension(targetWidth, headerHeight + bodyHeight + 2);
            setPreferredSize(dim);
            setMaximumSize(new Dimension(targetWidth, dim.height));
            setMinimumSize(new Dimension(Math.min(320, targetWidth), dim.height));
            revalidate();
        }
    }

    private final List<TranscriptItem> items = new ArrayList<>();
    private final List<CodeBlockPanel> codeBlocks = new ArrayList<>();
    private Consumer<String> copyHandler = CodeMessagePane::copyToSystemClipboard;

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

    public CodeMessagePane() {
        setEditable(false);
        setBackground(DarkTheme.BG_PRIMARY);
        setForeground(DarkTheme.TEXT_PRIMARY);
        setCaretColor(DarkTheme.TEXT_PRIMARY);
        setFont(DarkTheme.MONO_FONT);
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        initStyles();

        addComponentListener(new ComponentAdapter() {
            @Override
            public void componentResized(ComponentEvent e) {
                resizeEmbeddedCodeBlocks();
            }
        });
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
        items.clear();
        codeBlocks.clear();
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
        ChatItem item = new ChatItem(ts, sender, own, text == null ? "" : text, null);
        items.add(item);
        renderItem(item, System.currentTimeMillis());
        scrollToBottom();
    }

    public void appendEphemeralChatMessage(
            EphemeralMessageManager.EphemeralEntry entry, long nowMs) {
        if (entry == null || entry.isWiped() || entry.isExpired(nowMs)) {
            return;
        }
        String label = entry.own() ? entry.from() + " (you)" : entry.from();
        ChatItem item = new ChatItem(entry.ts(), label, entry.own(), null, entry);
        items.add(item);
        renderItem(item, nowMs);
        scrollToBottom();
    }

    public void updateEphemeralCountdowns(long nowMs) {
        for (TranscriptItem item : items) {
            if (item instanceof ChatItem chat && chat.ephemeralEntry != null && chat.countdownLabel != null) {
                chat.countdownLabel.setText(formatCountdownBadge(chat.ephemeralEntry, nowMs));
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

    private void rebuildDocument(long nowMs) {
        codeBlocks.clear();
        setText("");
        for (TranscriptItem item : items) {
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
                String time = TIME_FMT.format(Instant.ofEpochMilli(chat.ts));
                doc.insertString(doc.getLength(), "[" + time + "] ", timestampStyle);
                doc.insertString(
                        doc.getLength(),
                        chat.sender,
                        chat.own ? ownSenderStyle : peerSenderStyle);
                if (chat.ephemeralEntry != null) {
                    doc.insertString(doc.getLength(), " ", bodyTextStyle);
                    JLabel badge = createCountdownLabel(chat.ephemeralEntry, nowMs);
                    chat.countdownLabel = badge;
                    insertInlineComponent(doc, badge);
                }
                doc.insertString(doc.getLength(), ": ", bodyTextStyle);

                List<CodeDetector.Segment> segments = CodeDetector.detect(chat.resolveText());
                if (segments.isEmpty()) {
                    doc.insertString(doc.getLength(), "\n", bodyTextStyle);
                    return;
                }

                boolean startsWithCode = segments.get(0) instanceof CodeDetector.CodeSegment;
                if (startsWithCode) {
                    doc.insertString(doc.getLength(), "\n", bodyTextStyle);
                }

                for (int i = 0; i < segments.size(); i++) {
                    CodeDetector.Segment seg = segments.get(i);
                    if (seg instanceof CodeDetector.TextSegment textSeg) {
                        doc.insertString(doc.getLength(), textSeg.content(), bodyTextStyle);
                        boolean hasMore = i + 1 < segments.size();
                        if (hasMore || !textSeg.content().endsWith("\n")) {
                            doc.insertString(doc.getLength(), "\n", bodyTextStyle);
                        }
                    } else if (seg instanceof CodeDetector.CodeSegment codeSeg) {
                        CodeBlockPanel card = new CodeBlockPanel(
                                codeSeg.language(),
                                codeSeg.code(),
                                lineNumStyle,
                                keywordStyle,
                                stringStyle,
                                commentStyle,
                                numberStyle,
                                plainCodeStyle,
                                copyHandler);
                        card.updateWidth(computeCardWidth());
                        codeBlocks.add(card);
                        insertInlineComponent(doc, card);
                        doc.insertString(doc.getLength(), "\n", bodyTextStyle);
                    }
                }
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

    private JLabel createCountdownLabel(
            EphemeralMessageManager.EphemeralEntry entry, long nowMs) {
        JLabel badge = new JLabel(formatCountdownBadge(entry, nowMs));
        badge.setOpaque(true);
        badge.setBackground(DarkTheme.WARNING_BG);
        badge.setForeground(DarkTheme.WARNING_FG);
        badge.setFont(DarkTheme.UI_FONT_BOLD);
        badge.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.WARNING_FG, 1),
                BorderFactory.createEmptyBorder(1, 5, 1, 5)));
        badge.setAlignmentY(0.78f);
        return badge;
    }

    private static String formatCountdownBadge(
            EphemeralMessageManager.EphemeralEntry entry, long nowMs) {
        return "Self-destructs in "
                + EphemeralMessageManager.formatCountdown(entry.expiresAt(), nowMs);
    }

    private int computeCardWidth() {
        int width = getWidth();
        if (width <= 0) {
            return 520;
        }
        return Math.max(320, width - 36);
    }

    private void resizeEmbeddedCodeBlocks() {
        int width = computeCardWidth();
        for (CodeBlockPanel panel : codeBlocks) {
            panel.updateWidth(width);
        }
    }

    private void scrollToBottom() {
        SwingUtilities.invokeLater(() -> {
            int len = getDocument().getLength();
            setCaretPosition(len);
        });
    }

    private void initStyles() {
        StyleConstants.setFontFamily(timestampStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(timestampStyle, 12);
        StyleConstants.setForeground(timestampStyle, DarkTheme.TEXT_MUTED);

        StyleConstants.setFontFamily(systemStyle, DarkTheme.UI_FONT.getFamily());
        StyleConstants.setFontSize(systemStyle, 12);
        StyleConstants.setItalic(systemStyle, true);
        StyleConstants.setForeground(systemStyle, DarkTheme.TEXT_MUTED);

        StyleConstants.setFontFamily(ownSenderStyle, DarkTheme.UI_FONT_BOLD.getFamily());
        StyleConstants.setFontSize(ownSenderStyle, 13);
        StyleConstants.setBold(ownSenderStyle, true);
        StyleConstants.setForeground(ownSenderStyle, DarkTheme.SUCCESS_FG);

        StyleConstants.setFontFamily(peerSenderStyle, DarkTheme.UI_FONT_BOLD.getFamily());
        StyleConstants.setFontSize(peerSenderStyle, 13);
        StyleConstants.setBold(peerSenderStyle, true);
        StyleConstants.setForeground(peerSenderStyle, DarkTheme.ACCENT);

        StyleConstants.setFontFamily(bodyTextStyle, DarkTheme.UI_FONT.getFamily());
        StyleConstants.setFontSize(bodyTextStyle, 13);
        StyleConstants.setForeground(bodyTextStyle, DarkTheme.TEXT_PRIMARY);

        StyleConstants.setFontFamily(lineNumStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(lineNumStyle, 13);
        StyleConstants.setForeground(lineNumStyle, DarkTheme.TEXT_MUTED);

        StyleConstants.setFontFamily(keywordStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(keywordStyle, 13);
        StyleConstants.setBold(keywordStyle, true);
        StyleConstants.setForeground(keywordStyle, TOK_KEYWORD_FG);

        StyleConstants.setFontFamily(stringStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(stringStyle, 13);
        StyleConstants.setForeground(stringStyle, TOK_STRING_FG);

        StyleConstants.setFontFamily(commentStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(commentStyle, 13);
        StyleConstants.setItalic(commentStyle, true);
        StyleConstants.setForeground(commentStyle, TOK_COMMENT_FG);

        StyleConstants.setFontFamily(numberStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(numberStyle, 13);
        StyleConstants.setForeground(numberStyle, TOK_NUMBER_FG);

        StyleConstants.setFontFamily(plainCodeStyle, DarkTheme.MONO_FONT.getFamily());
        StyleConstants.setFontSize(plainCodeStyle, 13);
        StyleConstants.setForeground(plainCodeStyle, DarkTheme.TEXT_PRIMARY);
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
