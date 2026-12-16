import { useState } from "react";
import { CodeBlock } from "../chat/CodeBlock.tsx";
import {
  CODEPAD_LANGUAGES,
  MAX_CODEPAD_CONTENT_LENGTH,
  mapCodepadLanguageToBlockLanguage,
  type CodepadLanguage,
  type CodepadPayload,
} from "../collab/codepad.ts";

export interface CodepadPanelProps {
  roomId: string;
  state: CodepadPayload;
  lastEditedBy: string | null;
  hasConnectedPeers: boolean;
  onEditContent: (roomId: string, content: string) => void;
  onChangeLanguage: (roomId: string, language: CodepadLanguage) => void;
}

export function CodepadPanel({
  roomId,
  state,
  lastEditedBy,
  hasConnectedPeers,
  onEditContent,
  onChangeLanguage,
}: CodepadPanelProps) {
  const [showPreview, setShowPreview] = useState(false);

  return (
    <section className="collab-panel codepad-panel" aria-label="Code pad">
      <div className="collab-toolbar">
        <label className="codepad-lang-label">
          <span>Language</span>
          <select
            className="codepad-lang-select"
            aria-label="Code pad language"
            value={state.language}
            onChange={(e) =>
              onChangeLanguage(roomId, e.target.value as CodepadLanguage)
            }
          >
            {CODEPAD_LANGUAGES.map((lang) => (
              <option key={lang} value={lang}>
                {lang}
              </option>
            ))}
          </select>
        </label>

        <div className="collab-toolbar-actions">
          <button
            type="button"
            className={`btn-secondary btn-compact ${showPreview ? "btn-active" : ""}`}
            aria-pressed={showPreview}
            onClick={() => setShowPreview((prev) => !prev)}
          >
            Highlighted preview
          </button>
          <span className="collab-e2ee-badge">Encrypted end to end</span>
        </div>
      </div>

      <div className="collab-status-row">
        {!hasConnectedPeers ? (
          <span className="collab-offline-pill">
            Nobody else is connected
          </span>
        ) : (
          <span className="collab-meta-note">
            {`Revision ${state.rev}`}
          </span>
        )}
        <span className="collab-meta-note">
          {lastEditedBy ? `Last edited by ${lastEditedBy}` : "No edits yet"}
        </span>
        <span
          className={`codepad-char-counter ${
            state.content.length >= MAX_CODEPAD_CONTENT_LENGTH
              ? "at-limit"
              : state.content.length >= MAX_CODEPAD_CONTENT_LENGTH - 1000
                ? "near-limit"
                : ""
          }`}
        >
          {`${state.content.length}/${MAX_CODEPAD_CONTENT_LENGTH}`}
        </span>
      </div>

      <div className={`codepad-body ${showPreview ? "with-preview" : ""}`}>
        <textarea
          className="codepad-textarea"
          aria-label="Shared code pad editor"
          placeholder="Write or paste code here to collaborate in real time..."
          maxLength={MAX_CODEPAD_CONTENT_LENGTH}
          spellCheck={false}
          value={state.content}
          onChange={(e) => onEditContent(roomId, e.target.value)}
        />
        {showPreview && (
          <div className="codepad-preview">
            <CodeBlock
              code={state.content}
              language={mapCodepadLanguageToBlockLanguage(state.language)}
            />
          </div>
        )}
      </div>
    </section>
  );
}
