import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { CodeBlock } from "../CodeBlock.tsx";
import { detectCodeBlocks } from "../detectCodeBlocks.ts";
import { MessageContent } from "../MessageContent.tsx";
import { tokenize } from "../tokenizeCode.ts";

describe("features/chat/detectCodeBlocks", () => {
  it("detects triple-backtick fenced blocks with and without a language", () => {
    const withLang = "```python\ndef hello():\n    return 42\n```";
    expect(detectCodeBlocks(withLang)).toEqual([
      {
        kind: "code",
        language: "python",
        code: "def hello():\n    return 42",
      },
    ]);

    const withoutLang = "```\nplain snippet\nline 2\n```";
    expect(detectCodeBlocks(withoutLang)).toEqual([
      {
        kind: "code",
        language: "text",
        code: "plain snippet\nline 2",
      },
    ]);
  });

  it("preserves text before and after fenced blocks", () => {
    const mixed =
      "Check this out:\n```js\nfunction add(a, b) {\n  return a + b;\n}\n```\nLet me know if it works.";
    expect(detectCodeBlocks(mixed)).toEqual([
      { kind: "text", content: "Check this out:" },
      {
        kind: "code",
        language: "javascript",
        code: "function add(a, b) {\n  return a + b;\n}",
      },
      { kind: "text", content: "Let me know if it works." },
    ]);
  });

  it("detects clearly-code unfenced messages across Java, Python, JS, and #include", () => {
    const javaCode = "public class Main {\n  int x = 1;\n}";
    expect(detectCodeBlocks(javaCode)).toEqual([
      { kind: "code", language: "java", code: javaCode },
    ]);

    const pythonCode = "def greet(name):\n    return name";
    expect(detectCodeBlocks(pythonCode)).toEqual([
      { kind: "code", language: "python", code: pythonCode },
    ]);

    const jsCode = "import { x } from './m';\nfunction run() { return x; }";
    expect(detectCodeBlocks(jsCode)).toEqual([
      { kind: "code", language: "javascript", code: jsCode },
    ]);

    const cCode = "#include <stdio.h>\nint main() {\n  return 0;\n}";
    expect(detectCodeBlocks(cCode)).toEqual([
      { kind: "code", language: "text", code: cCode },
    ]);
  });

  it("keeps normal prose and HTML-looking text as plain text", () => {
    const htmlPayload = "<img onerror=alert(1) src=x>";
    expect(detectCodeBlocks(htmlPayload)).toEqual([
      { kind: "text", content: htmlPayload },
    ]);

    const oneLine = "function fake() {}";
    expect(detectCodeBlocks(oneLine)).toEqual([
      { kind: "text", content: oneLine },
    ]);
  });
});

describe("features/chat/tokenizeCode", () => {
  it("tokenizes Java keywords, strings, comments, numbers, and plain tokens", () => {
    const sample = 'public class A {\n  // note\n  int n = 42;\n  String s = "hi";\n}';
    const tokens = tokenize(sample, "java");

    expect(tokens.map((t) => t.value).join("")).toBe(sample);
    expect(tokens).toContainEqual({ type: "keyword", value: "public" });
    expect(tokens).toContainEqual({ type: "keyword", value: "class" });
    expect(tokens).toContainEqual({ type: "keyword", value: "int" });
    expect(tokens).toContainEqual({ type: "comment", value: "// note" });
    expect(tokens).toContainEqual({ type: "number", value: "42" });
    expect(tokens).toContainEqual({ type: "string", value: '"hi"' });
  });

  it("tokenizes Python keywords, comments, strings, and numbers", () => {
    const sample = "def fib(n):\n    # base\n    return 'ok' if n == 1 else 0";
    const tokens = tokenize(sample, "python");

    expect(tokens.map((t) => t.value).join("")).toBe(sample);
    expect(tokens).toContainEqual({ type: "keyword", value: "def" });
    expect(tokens).toContainEqual({ type: "keyword", value: "return" });
    expect(tokens).toContainEqual({ type: "comment", value: "# base" });
    expect(tokens).toContainEqual({ type: "string", value: "'ok'" });
    expect(tokens).toContainEqual({ type: "number", value: "1" });
    expect(tokens).toContainEqual({ type: "number", value: "0" });
  });

  it("tokenizes JavaScript keywords, comments, strings, and numbers", () => {
    const sample = "const total = 100; /* sum */\nfunction go() { return `x`; }";
    const tokens = tokenize(sample, "javascript");

    expect(tokens.map((t) => t.value).join("")).toBe(sample);
    expect(tokens).toContainEqual({ type: "keyword", value: "const" });
    expect(tokens).toContainEqual({ type: "keyword", value: "function" });
    expect(tokens).toContainEqual({ type: "keyword", value: "return" });
    expect(tokens).toContainEqual({ type: "number", value: "100" });
    expect(tokens).toContainEqual({ type: "comment", value: "/* sum */" });
    expect(tokens).toContainEqual({ type: "string", value: "`x`" });
  });

  it("keeps HTML-looking text as plain text tokens and escaped React text nodes", () => {
    const xss = '<img onerror=alert("xss") src=x>';
    const tokens = tokenize(xss, "javascript");
    expect(tokens.every((t) => t.type !== "keyword")).toBe(true);
    expect(tokens.map((t) => t.value).join("")).toBe(xss);

    const plainMarkup = renderToStaticMarkup(<MessageContent text={xss} />);
    expect(plainMarkup).not.toContain("<img");
    expect(plainMarkup).toContain("&lt;img onerror=alert(&quot;xss&quot;) src=x&gt;");

    const codeMarkup = renderToStaticMarkup(
      <CodeBlock code={`const tag = 1;\n${xss}`} language="javascript" />,
    );
    expect(codeMarkup).toContain("JavaScript");
    expect(codeMarkup).toContain("Copy");
    expect(codeMarkup).toContain(">1<");
    expect(codeMarkup).toContain(">2<");
    expect(codeMarkup).not.toContain("<img");
    expect(codeMarkup).toContain("&lt;img onerror=alert(");
  });
});
