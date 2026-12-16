import { useEffect, useMemo, useRef, useState } from "react";
import { CODE_LANGUAGE_LABELS, type CodeLanguage } from "./detectCodeBlocks.ts";
import { splitTokenLines, tokenize } from "./tokenizeCode.ts";

export interface CodeBlockProps {
  code: string;
  language: CodeLanguage;
}

/**
 * Styled syntax-highlighted code snippet block (Spec 4.1).
 *
 * Security invariant:
 * Every token and line is rendered strictly as a plain React text node
 * (never `dangerouslySetInnerHTML` or `innerHTML`), so message content such
 * as `<img onerror=...>` can never execute or inject HTML.
 */
export function CodeBlock({ code, language }: CodeBlockProps) {
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        globalThis.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const tokenLines = useMemo(
    () => splitTokenLines(tokenize(code, language)),
    [code, language],
  );

  async function handleCopy(): Promise<void> {
    try {
      await globalThis.navigator?.clipboard?.writeText(code);
      setCopied(true);
      if (copyTimerRef.current !== null) {
        globalThis.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = globalThis.setTimeout(() => {
        setCopied(false);
        copyTimerRef.current = null;
      }, 1600);
    } catch {
      // Clipboard API may be unavailable in insecure or restricted contexts.
    }
  }

  return (
    <div className="code-block" data-language={language}>
      <div className="code-block-header">
        <span className="code-block-lang">
          {CODE_LANGUAGE_LABELS[language]}
        </span>
        <button
          type="button"
          className="code-block-copy"
          onClick={() => void handleCopy()}
        >
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <div className="code-block-scroll">
        <pre className="code-block-pre">
          <code>
            {tokenLines.map((lineTokens, lineIdx) => (
              <span key={lineIdx} className="code-line">
                <span className="code-line-number" aria-hidden="true">
                  {lineIdx + 1}
                </span>
                <span className="code-line-content">
                  {lineTokens.length === 0
                    ? "\n"
                    : lineTokens.map((tok, tokIdx) => (
                        <span key={tokIdx} className={`tok-${tok.type}`}>
                          {tok.value}
                        </span>
                      ))}
                </span>
              </span>
            ))}
          </code>
        </pre>
      </div>
    </div>
  );
}
