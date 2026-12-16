/**
 * Pure live code pad protocol logic (Spec 4.2).
 *
 * Zero React dependencies so validation, revision increments, and
 * last-writer-wins conflict resolution can be unit tested directly.
 */

import type { CodeLanguage } from "../chat/detectCodeBlocks.ts";

export const CODEPAD_LANGUAGES = [
  "Java",
  "Python",
  "JavaScript",
  "Text",
] as const;

export type CodepadLanguage = (typeof CODEPAD_LANGUAGES)[number];

export const MAX_CODEPAD_CONTENT_LENGTH = 20_000;
export const CODEPAD_DEBOUNCE_MS = 300;

export interface CodepadPayload {
  rev: number;
  content: string;
  language: CodepadLanguage;
}

export interface CodepadResolveResult {
  accepted: boolean;
  state: CodepadPayload;
}

export function createInitialCodepadState(
  language: CodepadLanguage = "Text",
): CodepadPayload {
  return {
    rev: 0,
    content: "",
    language,
  };
}

/**
 * Validates an untrusted incoming `"codepad"` payload (`{ rev, content, language }`).
 * Rejects content over 20,000 characters, unknown languages, and invalid revisions.
 */
export function validateCodepadPayload(payload: unknown): CodepadPayload | null {
  if (
    typeof payload !== "object" ||
    payload === null ||
    Array.isArray(payload)
  ) {
    return null;
  }

  const record = payload as Record<string, unknown>;
  const { rev, content, language } = record;

  if (typeof rev !== "number" || !Number.isInteger(rev) || rev < 0) {
    return null;
  }

  if (
    typeof content !== "string" ||
    content.length > MAX_CODEPAD_CONTENT_LENGTH
  ) {
    return null;
  }

  if (
    typeof language !== "string" ||
    !(CODEPAD_LANGUAGES as readonly string[]).includes(language)
  ) {
    return null;
  }

  return {
    rev,
    content,
    language: language as CodepadLanguage,
  };
}

/**
 * Resolves a remote code pad update against local state using last-writer-wins
 * with a monotonic version counter:
 * - Accept `remote` if `remote.rev > local.rev`.
 * - If `remote.rev === local.rev`, accept `remote` only when `remoteUser` sorts
 *   lexicographically after `localUser` (deterministic tie-break).
 * - Otherwise keep `local`.
 *
 * Limitation: Simultaneous edits can overwrite each other because this uses
 * whole-document last-writer-wins with a version counter rather than a
 * real-time character-level merge such as CRDT or operational transformation.
 */
export function resolveCodepad(
  local: CodepadPayload,
  remote: CodepadPayload,
  remoteUser: string,
  localUser: string,
): CodepadResolveResult {
  if (remote.rev > local.rev) {
    return { accepted: true, state: remote };
  }
  if (remote.rev === local.rev && remoteUser > localUser) {
    return { accepted: true, state: remote };
  }
  return { accepted: false, state: local };
}

/**
 * Computes the next revision number for a local edit:
 * `rev = max(local.rev, lastSeenRemoteRev) + 1`.
 */
export function nextLocalCodepadRev(
  localRev: number,
  lastSeenRemoteRev: number,
): number {
  return Math.max(localRev, lastSeenRemoteRev) + 1;
}

/**
 * Applies a local content or language edit and advances `rev`.
 */
export function applyLocalCodepadEdit(
  local: CodepadPayload,
  lastSeenRemoteRev: number,
  patch: { content?: string; language?: CodepadLanguage },
): CodepadPayload {
  const nextContent =
    patch.content !== undefined
      ? patch.content.slice(0, MAX_CODEPAD_CONTENT_LENGTH)
      : local.content;
  const nextLanguage = patch.language ?? local.language;
  return {
    rev: nextLocalCodepadRev(local.rev, lastSeenRemoteRev),
    content: nextContent,
    language: nextLanguage,
  };
}

/**
 * Maps a Code pad language label to the Spec 4.1 `CodeBlock` language key.
 */
export function mapCodepadLanguageToBlockLanguage(
  language: CodepadLanguage,
): CodeLanguage {
  switch (language) {
    case "Java":
      return "java";
    case "Python":
      return "python";
    case "JavaScript":
      return "javascript";
    case "Text":
      return "text";
  }
}
