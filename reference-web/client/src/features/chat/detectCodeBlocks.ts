/**
 * Pure message code-block detection (Spec 4.1).
 *
 * Detects:
 * 1. Triple-backtick fenced blocks (with optional language identifier), while
 *    preserving text before, between, and after fenced blocks as normal text.
 * 2. Clearly-code unfenced messages containing code keywords ("public class",
 *    "def ", "function ", "#include", "import ", etc.) combined with braces or
 *    colons across at least 2 lines.
 *
 * Zero React dependencies so this module can be unit tested directly.
 */

export type CodeLanguage = "java" | "python" | "javascript" | "text";

export const CODE_LANGUAGE_LABELS: Record<CodeLanguage, string> = {
  java: "Java",
  python: "Python",
  javascript: "JavaScript",
  text: "Text",
};

export type MessageSegment =
  | { kind: "text"; content: string }
  | { kind: "code"; language: CodeLanguage; code: string };

const FENCE_RE = /```([A-Za-z0-9_+-]*)[ \t]*\r?\n([\s\S]*?)```/g;

function normalizeFenceLanguage(rawTag: string): CodeLanguage {
  const normalized = rawTag.trim().toLowerCase();
  if (normalized === "java") {
    return "java";
  }
  if (normalized === "python" || normalized === "py") {
    return "python";
  }
  if (
    normalized === "javascript" ||
    normalized === "js" ||
    normalized === "jsx"
  ) {
    return "javascript";
  }
  return "text";
}

function trimFenceSurround(text: string): string {
  return text.replace(/^\r?\n+/, "").replace(/\r?\n+$/, "");
}

function inferUnfencedCodeLanguage(message: string): CodeLanguage | null {
  const lines = message.split(/\r?\n/);
  const nonEmptyLines = lines.filter((line) => line.trim().length > 0);
  if (lines.length < 2 || nonEmptyLines.length < 2) {
    return null;
  }

  const hasBraces = /[{}]/.test(message);
  const hasColon = /:/.test(message);
  if (!hasBraces && !hasColon) {
    return null;
  }

  const hasJavaKeyword =
    /\bpublic\s+class\b/.test(message) ||
    /\bpublic\s+static\s+void\b/.test(message) ||
    /\b(?:private|protected)\s+(?:static\s+)?[\w<>[\]]+\s+\w+/.test(
      message,
    ) ||
    /\bSystem\.out\.print/.test(message) ||
    /\bimport\s+java\./.test(message);

  if (hasJavaKeyword && hasBraces) {
    return "java";
  }

  const hasPythonKeyword =
    /(?:^|\r?\n)\s*def\s+[A-Za-z_]\w*\s*\(/.test(message) ||
    /(?:^|\r?\n)\s*class\s+[A-Za-z_]\w*(?:\([^)]*\))?\s*:/.test(message) ||
    /(?:^|\r?\n)\s*from\s+[A-Za-z_][\w.]*\s+import\s+/.test(message) ||
    (/(?:^|\r?\n)\s*import\s+[A-Za-z_][\w.]*/.test(message) &&
      /(?:^|\r?\n)\s*(?:def|class|if|for|while|with|try)\b[^\n]*:\s*(?:\r?\n|$)/.test(
        message,
      ));

  if (hasPythonKeyword && hasColon) {
    return "python";
  }

  const hasJsKeyword =
    /\bfunction\s+[A-Za-z_$][\w$]*\s*\(/.test(message) ||
    /\bfunction\s*\(/.test(message) ||
    /=>\s*\{/.test(message) ||
    (/\b(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=/.test(message) && hasBraces) ||
    (/\bimport\s+[\s\S]*?\bfrom\s+["']/.test(message) && hasBraces) ||
    (/\bexport\s+(?:default\s+|function\s+|const\s+|class\s+)/.test(message) &&
      hasBraces) ||
    (/\bconsole\.log\s*\(/.test(message) && hasBraces);

  if (hasJsKeyword && hasBraces) {
    return "javascript";
  }

  const hasGenericCodeKeyword =
    /(?:^|\r?\n)\s*#include\s*[<"]/.test(message) ||
    /\bpublic\s+class\b/.test(message) ||
    /\bdef\s+[A-Za-z_]\w*\s*\(/.test(message) ||
    /\bfunction\b/.test(message) ||
    /(?:^|\r?\n)\s*import\s+/.test(message);

  if (hasGenericCodeKeyword && (hasBraces || hasColon)) {
    return "text";
  }

  return null;
}

/**
 * Splits a message into `"text"` and `"code"` segments.
 * Plain text is never interpreted as HTML; callers must render text segments
 * and code tokens strictly as React text nodes.
 */
export function detectCodeBlocks(message: string): MessageSegment[] {
  if (message.length === 0) {
    return [];
  }

  const segments: MessageSegment[] = [];
  FENCE_RE.lastIndex = 0;

  let lastIndex = 0;
  let match: RegExpExecArray | null = FENCE_RE.exec(message);

  while (match !== null) {
    const before = trimFenceSurround(message.slice(lastIndex, match.index));
    if (before.length > 0) {
      segments.push({ kind: "text", content: before });
    }

    const language = normalizeFenceLanguage(match[1] ?? "");
    const codeBody = (match[2] ?? "").replace(/\r?\n$/, "");
    segments.push({
      kind: "code",
      language,
      code: codeBody,
    });

    lastIndex = FENCE_RE.lastIndex;
    match = FENCE_RE.exec(message);
  }

  if (segments.length > 0) {
    const after = trimFenceSurround(message.slice(lastIndex));
    if (after.length > 0) {
      segments.push({ kind: "text", content: after });
    }
    return segments;
  }

  const unfencedLanguage = inferUnfencedCodeLanguage(message);
  if (unfencedLanguage !== null) {
    return [
      {
        kind: "code",
        language: unfencedLanguage,
        code: message.replace(/\r?\n$/, ""),
      },
    ];
  }

  return [{ kind: "text", content: message }];
}
