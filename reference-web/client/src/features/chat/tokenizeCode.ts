import type { CodeLanguage } from "./detectCodeBlocks.ts";

/**
 * Lightweight self-contained syntax tokenizer for Java, Python, and JavaScript
 * (Spec 4.1). Produces lossless tokens (`keyword`, `string`, `comment`,
 * `number`, `plain`) with zero external dependencies and zero React code.
 */

export type TokenType = "keyword" | "string" | "comment" | "number" | "plain";

export interface CodeToken {
  type: TokenType;
  value: string;
}

const JAVA_KEYWORDS = new Set([
  "abstract",
  "assert",
  "boolean",
  "break",
  "byte",
  "case",
  "catch",
  "char",
  "class",
  "const",
  "continue",
  "default",
  "do",
  "double",
  "else",
  "enum",
  "extends",
  "false",
  "final",
  "finally",
  "float",
  "for",
  "goto",
  "if",
  "implements",
  "import",
  "instanceof",
  "int",
  "interface",
  "long",
  "native",
  "new",
  "null",
  "package",
  "private",
  "protected",
  "public",
  "record",
  "return",
  "short",
  "static",
  "strictfp",
  "super",
  "switch",
  "synchronized",
  "this",
  "throw",
  "throws",
  "transient",
  "true",
  "try",
  "var",
  "void",
  "volatile",
  "while",
]);

const PYTHON_KEYWORDS = new Set([
  "False",
  "None",
  "True",
  "and",
  "as",
  "assert",
  "async",
  "await",
  "break",
  "class",
  "continue",
  "def",
  "del",
  "elif",
  "else",
  "except",
  "finally",
  "for",
  "from",
  "global",
  "if",
  "import",
  "in",
  "is",
  "lambda",
  "nonlocal",
  "not",
  "or",
  "pass",
  "raise",
  "return",
  "try",
  "while",
  "with",
  "yield",
]);

const JAVASCRIPT_KEYWORDS = new Set([
  "async",
  "await",
  "break",
  "case",
  "catch",
  "class",
  "const",
  "continue",
  "debugger",
  "default",
  "delete",
  "do",
  "else",
  "export",
  "extends",
  "false",
  "finally",
  "for",
  "from",
  "function",
  "if",
  "import",
  "in",
  "instanceof",
  "let",
  "new",
  "null",
  "of",
  "return",
  "static",
  "super",
  "switch",
  "this",
  "throw",
  "true",
  "try",
  "typeof",
  "undefined",
  "var",
  "void",
  "while",
  "with",
  "yield",
]);

const KEYWORD_SETS: Record<Exclude<CodeLanguage, "text">, ReadonlySet<string>> =
  {
    java: JAVA_KEYWORDS,
    python: PYTHON_KEYWORDS,
    javascript: JAVASCRIPT_KEYWORDS,
  };

function isIdentifierStart(ch: string, language: CodeLanguage): boolean {
  if (language === "python") {
    return /[A-Za-z_]/.test(ch);
  }
  return /[A-Za-z_$]/.test(ch);
}

function isIdentifierPart(ch: string, language: CodeLanguage): boolean {
  if (language === "python") {
    return /[A-Za-z0-9_]/.test(ch);
  }
  return /[A-Za-z0-9_$]/.test(ch);
}

function readQuotedString(
  code: string,
  start: number,
  quote: string,
  allowNewline: boolean,
): number {
  let i = start + quote.length;
  while (i < code.length) {
    if (quote.length === 3 && code.startsWith(quote, i)) {
      return i + 3;
    }
    const ch = code[i];
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (quote.length === 1 && ch === quote) {
      return i + 1;
    }
    if (!allowNewline && (ch === "\n" || ch === "\r")) {
      return i;
    }
    i += 1;
  }
  return code.length;
}

function matchNumberLength(code: string, start: number): number {
  const slice = code.slice(start);
  const match =
    /^(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|\d[\d_]*(?:\.[\d_]+)?(?:[eE][+-]?\d+)?[fFdDlLnN]?)/.exec(
      slice,
    );
  return match ? match[0].length : 0;
}

function pushToken(
  tokens: CodeToken[],
  type: TokenType,
  value: string,
): void {
  if (value.length === 0) {
    return;
  }
  const prev = tokens[tokens.length - 1];
  if (prev && prev.type === "plain" && type === "plain") {
    prev.value += value;
    return;
  }
  tokens.push({ type, value });
}

/**
 * Tokenizes source code into `keyword`, `string`, `comment`, `number`, and
 * `plain` tokens. Joining all token values always equals the original `code`.
 */
export function tokenize(code: string, language: CodeLanguage): CodeToken[] {
  if (code.length === 0) {
    return [];
  }
  if (language === "text") {
    return [{ type: "plain", value: code }];
  }

  const keywords = KEYWORD_SETS[language];
  const tokens: CodeToken[] = [];
  let i = 0;

  while (i < code.length) {
    const ch = code[i];

    // Comments
    if (language === "python" && ch === "#") {
      const nl = code.indexOf("\n", i);
      const end = nl === -1 ? code.length : nl;
      pushToken(tokens, "comment", code.slice(i, end));
      i = end;
      continue;
    }

    if (
      (language === "java" || language === "javascript") &&
      ch === "/" &&
      code[i + 1] === "/"
    ) {
      const nl = code.indexOf("\n", i);
      const end = nl === -1 ? code.length : nl;
      pushToken(tokens, "comment", code.slice(i, end));
      i = end;
      continue;
    }

    if (
      (language === "java" || language === "javascript") &&
      ch === "/" &&
      code[i + 1] === "*"
    ) {
      const closeIdx = code.indexOf("*/", i + 2);
      const end = closeIdx === -1 ? code.length : closeIdx + 2;
      pushToken(tokens, "comment", code.slice(i, end));
      i = end;
      continue;
    }

    // Triple-quoted strings (Python & Java text blocks)
    if (
      (language === "python" &&
        (code.startsWith('"""', i) || code.startsWith("'''", i))) ||
      (language === "java" && code.startsWith('"""', i))
    ) {
      const quote = code.slice(i, i + 3);
      const end = readQuotedString(code, i, quote, true);
      pushToken(tokens, "string", code.slice(i, end));
      i = end;
      continue;
    }

    // Single/double/backtick strings
    if (
      ch === '"' ||
      ch === "'" ||
      (language === "javascript" && ch === "`")
    ) {
      const allowNewline = ch === "`";
      const end = readQuotedString(code, i, ch, allowNewline);
      pushToken(tokens, "string", code.slice(i, end));
      i = end;
      continue;
    }

    // Numbers (only when not immediately following an identifier character)
    if (
      ch >= "0" &&
      ch <= "9" &&
      (i === 0 || !isIdentifierPart(code[i - 1], language))
    ) {
      const len = matchNumberLength(code, i);
      if (len > 0) {
        pushToken(tokens, "number", code.slice(i, i + len));
        i += len;
        continue;
      }
    }

    // Identifiers and keywords
    if (isIdentifierStart(ch, language)) {
      let end = i + 1;
      while (end < code.length && isIdentifierPart(code[end], language)) {
        end += 1;
      }
      const word = code.slice(i, end);
      pushToken(
        tokens,
        keywords.has(word) ? "keyword" : "plain",
        word,
      );
      i = end;
      continue;
    }

    // Everything else is plain text (operators, whitespace, HTML characters, etc.)
    pushToken(tokens, "plain", ch);
    i += 1;
  }

  return tokens;
}

/**
 * Splits a token stream on `\n` into per-line token arrays so multi-line
 * strings and block comments preserve their token type across line numbers.
 */
export function splitTokenLines(tokens: readonly CodeToken[]): CodeToken[][] {
  const lines: CodeToken[][] = [[]];

  for (const token of tokens) {
    const parts = token.value.split("\n");
    for (let idx = 0; idx < parts.length; idx += 1) {
      if (idx > 0) {
        lines.push([]);
      }
      const part = parts[idx];
      if (part.length > 0) {
        lines[lines.length - 1].push({ type: token.type, value: part });
      }
    }
  }

  return lines;
}
