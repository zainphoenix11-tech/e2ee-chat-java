import { useMemo } from "react";
import { CodeBlock } from "./CodeBlock.tsx";
import { detectCodeBlocks } from "./detectCodeBlocks.ts";

export interface MessageContentProps {
  text: string;
}

/**
 * Renders chat message content with auto-detected code blocks (Spec 4.1).
 * All plain text segments are rendered strictly as React text nodes.
 */
export function MessageContent({ text }: MessageContentProps) {
  const segments = useMemo(() => detectCodeBlocks(text), [text]);

  return (
    <div className="message-content">
      {segments.map((segment, index) =>
        segment.kind === "code" ? (
          <CodeBlock
            key={index}
            code={segment.code}
            language={segment.language}
          />
        ) : (
          <span key={index} className="message-text-segment">
            {segment.content}
          </span>
        ),
      )}
    </div>
  );
}
