package com.e2ee.client.ui;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Self-contained lossless syntax tokenizer for Java, Python, and JavaScript (Spec 4.1).
 *
 * <p>Concatenating all emitted token values always reproduces the exact input string.
 */
public final class SyntaxTokenizer {

    public enum TokenType {
        KEYWORD,
        STRING,
        COMMENT,
        NUMBER,
        PLAIN
    }

    public record Token(TokenType type, String value) {
    }

    private static final Set<String> JAVA_KEYWORDS = Set.of(
            "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class",
            "const", "continue", "default", "do", "double", "else", "enum", "extends", "false",
            "final", "finally", "float", "for", "goto", "if", "implements", "import", "instanceof",
            "int", "interface", "long", "native", "new", "null", "package", "private", "protected",
            "public", "record", "return", "sealed", "permits", "short", "static", "strictfp",
            "super", "switch", "synchronized", "this", "throw", "throws", "transient", "true",
            "try", "var", "void", "volatile", "while", "yield");

    private static final Set<String> PYTHON_KEYWORDS = Set.of(
            "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
            "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
            "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise",
            "return", "try", "while", "with", "yield");

    private static final Set<String> JAVASCRIPT_KEYWORDS = Set.of(
            "async", "await", "break", "case", "catch", "class", "const", "continue", "debugger",
            "default", "delete", "do", "else", "export", "extends", "false", "finally", "for",
            "from", "function", "if", "import", "in", "instanceof", "let", "new", "null", "of",
            "return", "static", "super", "switch", "this", "throw", "true", "try", "typeof",
            "undefined", "var", "void", "while", "with", "yield");

    private static final Pattern NUMBER_PATTERN = Pattern.compile(
            "^(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|"
                    + "\\d[\\d_]*(?:\\.[\\d_]+)?(?:[eE][+-]?\\d+)?[fFdDlLnN]?)");

    private SyntaxTokenizer() {
    }

    public static List<Token> tokenize(String code, CodeDetector.Language language) {
        if (code == null || code.isEmpty()) {
            return List.of();
        }
        CodeDetector.Language effectiveLang = language == null ? CodeDetector.Language.TEXT : language;
        if (effectiveLang == CodeDetector.Language.TEXT) {
            return List.of(new Token(TokenType.PLAIN, code));
        }

        Set<String> keywords = keywordSet(effectiveLang);
        List<Token> tokens = new ArrayList<>();
        StringBuilder plainBuf = new StringBuilder();
        int i = 0;
        int len = code.length();

        while (i < len) {
            char ch = code.charAt(i);

            // Line comments
            if (effectiveLang == CodeDetector.Language.PYTHON && ch == '#') {
                flushPlain(plainBuf, tokens);
                int nl = code.indexOf('\n', i);
                int end = nl == -1 ? len : nl;
                tokens.add(new Token(TokenType.COMMENT, code.substring(i, end)));
                i = end;
                continue;
            }
            if ((effectiveLang == CodeDetector.Language.JAVA
                    || effectiveLang == CodeDetector.Language.JAVASCRIPT)
                    && ch == '/' && i + 1 < len && code.charAt(i + 1) == '/') {
                flushPlain(plainBuf, tokens);
                int nl = code.indexOf('\n', i);
                int end = nl == -1 ? len : nl;
                tokens.add(new Token(TokenType.COMMENT, code.substring(i, end)));
                i = end;
                continue;
            }

            // Block comments
            if ((effectiveLang == CodeDetector.Language.JAVA
                    || effectiveLang == CodeDetector.Language.JAVASCRIPT)
                    && ch == '/' && i + 1 < len && code.charAt(i + 1) == '*') {
                flushPlain(plainBuf, tokens);
                int closeIdx = code.indexOf("*/", i + 2);
                int end = closeIdx == -1 ? len : closeIdx + 2;
                tokens.add(new Token(TokenType.COMMENT, code.substring(i, end)));
                i = end;
                continue;
            }

            // Triple-quoted strings (Python """ / ''', Java """ text blocks)
            if ((effectiveLang == CodeDetector.Language.PYTHON
                    && (code.startsWith("\"\"\"", i) || code.startsWith("'''", i)))
                    || (effectiveLang == CodeDetector.Language.JAVA && code.startsWith("\"\"\"", i))) {
                flushPlain(plainBuf, tokens);
                String quote = code.substring(i, i + 3);
                int end = readQuotedString(code, i, quote, true);
                tokens.add(new Token(TokenType.STRING, code.substring(i, end)));
                i = end;
                continue;
            }

            // Single, double, or JS template backtick strings
            if (ch == '"' || ch == '\'' || (effectiveLang == CodeDetector.Language.JAVASCRIPT && ch == '`')) {
                flushPlain(plainBuf, tokens);
                boolean allowNewline = ch == '`';
                int end = readQuotedString(code, i, String.valueOf(ch), allowNewline);
                tokens.add(new Token(TokenType.STRING, code.substring(i, end)));
                i = end;
                continue;
            }

            // Numeric literals (not immediately following an identifier character)
            if (ch >= '0' && ch <= '9' && (i == 0 || !isIdentifierPart(code.charAt(i - 1), effectiveLang))) {
                int numLen = matchNumberLength(code, i);
                if (numLen > 0) {
                    flushPlain(plainBuf, tokens);
                    tokens.add(new Token(TokenType.NUMBER, code.substring(i, i + numLen)));
                    i += numLen;
                    continue;
                }
            }

            // Identifiers and keywords
            if (isIdentifierStart(ch, effectiveLang)) {
                int end = i + 1;
                while (end < len && isIdentifierPart(code.charAt(end), effectiveLang)) {
                    end++;
                }
                String word = code.substring(i, end);
                if (keywords.contains(word)) {
                    flushPlain(plainBuf, tokens);
                    tokens.add(new Token(TokenType.KEYWORD, word));
                } else {
                    plainBuf.append(word);
                }
                i = end;
                continue;
            }

            plainBuf.append(ch);
            i++;
        }

        flushPlain(plainBuf, tokens);
        return Collections.unmodifiableList(tokens);
    }

    /**
     * Splits a token list on {@code '\n'} into per-line token lists so multi-line strings and block
     * comments keep their token type across line numbers.
     */
    public static List<List<Token>> splitLines(List<Token> tokens) {
        List<List<Token>> lines = new ArrayList<>();
        lines.add(new ArrayList<>());
        if (tokens == null) {
            return lines;
        }
        for (Token token : tokens) {
            String value = token.value();
            int start = 0;
            int nl;
            while ((nl = value.indexOf('\n', start)) >= 0) {
                String part = stripTrailingCarriageReturn(value.substring(start, nl));
                if (!part.isEmpty()) {
                    lines.get(lines.size() - 1).add(new Token(token.type(), part));
                }
                lines.add(new ArrayList<>());
                start = nl + 1;
            }
            String tail = stripTrailingCarriageReturn(value.substring(start));
            if (!tail.isEmpty()) {
                lines.get(lines.size() - 1).add(new Token(token.type(), tail));
            }
        }
        return lines;
    }

    private static String stripTrailingCarriageReturn(String s) {
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }

    private static Set<String> keywordSet(CodeDetector.Language language) {
        return switch (language) {
            case JAVA -> JAVA_KEYWORDS;
            case PYTHON -> PYTHON_KEYWORDS;
            case JAVASCRIPT -> JAVASCRIPT_KEYWORDS;
            case TEXT -> Set.of();
        };
    }

    private static void flushPlain(StringBuilder plainBuf, List<Token> tokens) {
        if (plainBuf.length() > 0) {
            tokens.add(new Token(TokenType.PLAIN, plainBuf.toString()));
            plainBuf.setLength(0);
        }
    }

    private static boolean isIdentifierStart(char ch, CodeDetector.Language lang) {
        if (ch == '_' || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) {
            return true;
        }
        return lang != CodeDetector.Language.PYTHON && ch == '$';
    }

    private static boolean isIdentifierPart(char ch, CodeDetector.Language lang) {
        return isIdentifierStart(ch, lang) || (ch >= '0' && ch <= '9');
    }

    private static int readQuotedString(String code, int start, String quote, boolean allowNewline) {
        int len = code.length();
        int qLen = quote.length();
        int i = start + qLen;
        while (i < len) {
            if (qLen == 3 && code.startsWith(quote, i)) {
                return i + 3;
            }
            char ch = code.charAt(i);
            if (ch == '\\') {
                i = Math.min(len, i + 2);
                continue;
            }
            if (qLen == 1 && ch == quote.charAt(0)) {
                return i + 1;
            }
            if (!allowNewline && (ch == '\n' || ch == '\r')) {
                return i;
            }
            i++;
        }
        return len;
    }

    private static int matchNumberLength(String code, int start) {
        Matcher m = NUMBER_PATTERN.matcher(code.substring(start));
        return m.find() ? m.group(0).length() : 0;
    }
}
