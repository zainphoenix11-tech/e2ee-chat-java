package com.e2ee.client.ui;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure message code-block detector (Spec 4.1).
 *
 * <p>Detects triple-backtick fenced blocks (preserving surrounding prose as plain text) as well as
 * clearly-code unfenced multi-line snippets for Java, Python, JavaScript, and generic C-style code.
 */
public final class CodeDetector {

    public enum Language {
        JAVA("Java"),
        PYTHON("Python"),
        JAVASCRIPT("JavaScript"),
        TEXT("Text");

        private final String displayLabel;

        Language(String displayLabel) {
            this.displayLabel = displayLabel;
        }

        public String displayLabel() {
            return displayLabel;
        }
    }

    public sealed interface Segment permits TextSegment, CodeSegment {
    }

    public record TextSegment(String content) implements Segment {
    }

    public record CodeSegment(Language language, String code) implements Segment {
    }

    private static final Pattern FENCE_PATTERN =
            Pattern.compile("```([A-Za-z0-9_+-]*)[ \\t]*\\r?\\n([\\s\\S]*?)```");

    private static final Pattern JAVA_KEYWORDS = Pattern.compile(
            "\\bpublic\\s+class\\b"
                    + "|\\bpublic\\s+static\\s+void\\b"
                    + "|\\b(?:private|protected)\\s+(?:static\\s+)?[\\w<>\\[\\]]+\\s+\\w+"
                    + "|\\bSystem\\.out\\.print"
                    + "|\\bimport\\s+java\\.");

    private static final Pattern PY_DEF_OR_CLASS_OR_FROM = Pattern.compile(
            "^\\s*(?:def\\s+[A-Za-z_]\\w*\\s*\\("
                    + "|class\\s+[A-Za-z_]\\w*(?:\\([^)]*\\))?\\s*:"
                    + "|from\\s+[A-Za-z_][\\w.]*\\s+import\\s+)",
            Pattern.MULTILINE);
    private static final Pattern PY_IMPORT =
            Pattern.compile("^\\s*import\\s+[A-Za-z_][\\w.]*", Pattern.MULTILINE);
    private static final Pattern PY_COLON_BLOCK = Pattern.compile(
            "^\\s*(?:def|class|if|for|while|with|try)\\b[^\\r\\n]*:\\s*$",
            Pattern.MULTILINE);

    private static final Pattern JS_KEYWORDS = Pattern.compile(
            "\\bfunction\\s+[A-Za-z_$][\\w$]*\\s*\\("
                    + "|\\bfunction\\s*\\("
                    + "|=>\\s*\\{"
                    + "|\\b(?:const|let|var)\\s+[A-Za-z_$][\\w$]*\\s*="
                    + "|\\bimport\\s+[\\s\\S]*?\\bfrom\\s+[\"']"
                    + "|\\bexport\\s+(?:default\\s+|function\\s+|const\\s+|class\\s+)"
                    + "|\\bconsole\\.log\\s*\\(");

    private static final Pattern GENERIC_KEYWORDS = Pattern.compile(
            "^\\s*#include\\s*[<\"\\[]"
                    + "|\\bpublic\\s+class\\b"
                    + "|\\bdef\\s+[A-Za-z_]\\w*\\s*\\("
                    + "|\\bfunction\\b"
                    + "|^\\s*import\\s+",
            Pattern.MULTILINE);

    private CodeDetector() {
    }

    public static List<Segment> detect(String message) {
        if (message == null || message.isEmpty()) {
            return List.of();
        }

        List<Segment> segments = new ArrayList<>();
        Matcher matcher = FENCE_PATTERN.matcher(message);
        int lastIndex = 0;

        while (matcher.find()) {
            String before = trimFenceSurround(message.substring(lastIndex, matcher.start()));
            if (!before.isEmpty()) {
                segments.add(new TextSegment(before));
            }
            Language lang = normalizeFenceLanguage(matcher.group(1));
            String codeBody = stripSingleTrailingNewline(matcher.group(2));
            segments.add(new CodeSegment(lang, codeBody));
            lastIndex = matcher.end();
        }

        if (!segments.isEmpty()) {
            String after = trimFenceSurround(message.substring(lastIndex));
            if (!after.isEmpty()) {
                segments.add(new TextSegment(after));
            }
            return List.copyOf(segments);
        }

        Language unfenced = inferUnfencedLanguage(message);
        if (unfenced != null) {
            return List.of(new CodeSegment(unfenced, stripSingleTrailingNewline(message)));
        }

        return List.of(new TextSegment(message));
    }

    private static Language normalizeFenceLanguage(String rawTag) {
        if (rawTag == null) {
            return Language.TEXT;
        }
        String normalized = rawTag.trim().toLowerCase(Locale.ROOT);
        return switch (normalized) {
            case "java" -> Language.JAVA;
            case "python", "py" -> Language.PYTHON;
            case "javascript", "js", "jsx" -> Language.JAVASCRIPT;
            default -> Language.TEXT;
        };
    }

    private static String trimFenceSurround(String text) {
        int start = 0;
        while (start < text.length()) {
            char c = text.charAt(start);
            if (c == '\n') {
                start++;
            } else if (c == '\r' && start + 1 < text.length() && text.charAt(start + 1) == '\n') {
                start += 2;
            } else {
                break;
            }
        }
        int end = text.length();
        while (end > start) {
            char c = text.charAt(end - 1);
            if (c == '\n') {
                end--;
                if (end > start && text.charAt(end - 1) == '\r') {
                    end--;
                }
            } else {
                break;
            }
        }
        return text.substring(start, end);
    }

    private static String stripSingleTrailingNewline(String text) {
        if (text.endsWith("\r\n")) {
            return text.substring(0, text.length() - 2);
        }
        if (text.endsWith("\n")) {
            return text.substring(0, text.length() - 1);
        }
        return text;
    }

    private static Language inferUnfencedLanguage(String message) {
        String[] lines = message.split("\\r?\\n", -1);
        if (lines.length < 2) {
            return null;
        }
        int nonEmptyLines = 0;
        for (String line : lines) {
            if (!line.isBlank()) {
                nonEmptyLines++;
            }
        }
        if (nonEmptyLines < 2) {
            return null;
        }

        boolean hasBraces = message.indexOf('{') >= 0 || message.indexOf('}') >= 0;
        boolean hasColon = message.indexOf(':') >= 0;
        if (!hasBraces && !hasColon) {
            return null;
        }

        if (hasBraces && JAVA_KEYWORDS.matcher(message).find()) {
            return Language.JAVA;
        }

        if (hasColon && (PY_DEF_OR_CLASS_OR_FROM.matcher(message).find()
                || (PY_IMPORT.matcher(message).find() && PY_COLON_BLOCK.matcher(message).find()))) {
            return Language.PYTHON;
        }

        if (hasBraces && JS_KEYWORDS.matcher(message).find()) {
            return Language.JAVASCRIPT;
        }

        if (GENERIC_KEYWORDS.matcher(message).find()) {
            return Language.TEXT;
        }

        return null;
    }
}
