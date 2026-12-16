/**
 * Allowed envelope discriminator types defined by the WireEnvelope schema.
 * Keeping this list explicit prevents unknown message types from entering
 * room broadcasts while remaining completely blind to encrypted payloads.
 */
export const ALLOWED_ENVELOPE_TYPES = [
  "text",
  "file-chunk",
  "dummy",
  "whiteboard",
  "codepad",
  "key-share",
  "hello",
] as const;

export type EnvelopeType = (typeof ALLOWED_ENVELOPE_TYPES)[number];

/** Maximum serialized frame size (64 KiB) to guard against memory exhaustion. */
export const MAX_FRAME_BYTES = 64 * 1024;

/** Maximum length for group roomId and from identifiers. */
export const MAX_ID_LENGTH = 64;
/** Maximum length for leave control frame roomId (allows `dm:<32>:<32>`). */
export const MAX_LEAVE_ROOM_ID_LENGTH = 128;

const ALLOWED_TYPE_SET = new Set<string>(ALLOWED_ENVELOPE_TYPES);
const CANONICAL_USERNAME_RE = /^[a-z0-9_]{3,32}$/;

/**
 * Minimal routing metadata extracted by the blind relay.
 * Notice that ct, iv, wrappedKeys, and sig are intentionally omitted because
 * the server must never inspect or depend on cryptographic payload fields.
 */
export interface ValidatedEnvelopeMeta {
  v: 1;
  type: EnvelopeType;
  roomId: string;
  from: string;
}

export interface AuthControlFrame {
  control: "auth";
  token: string;
}

export interface LeaveControlFrame {
  control: "leave";
  roomId: string;
}

function isValidIdentifier(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.trim().length > 0 &&
    value.length <= MAX_ID_LENGTH
  );
}

export function isDmRoomId(roomId: string): boolean {
  return roomId.startsWith("dm:");
}

/**
 * Parses a deterministic 1:1 direct-chat roomId of the form `dm:<userA>:<userB>`,
 * where both names are canonical lowercase usernames sorted alphabetically.
 *
 * Why enforce sorting and lowercase: it guarantees both participants compute
 * the exact same roomId regardless of who initiates the chat, and prevents
 * ambiguous aliases like `dm:Bob:alice` vs `dm:alice:bob`.
 */
export function parseDmRoomId(roomId: string): [string, string] | null {
  if (!roomId.startsWith("dm:")) {
    return null;
  }
  const parts = roomId.split(":");
  if (parts.length !== 3) {
    return null;
  }
  const [, userA, userB] = parts;
  if (!CANONICAL_USERNAME_RE.test(userA) || !CANONICAL_USERNAME_RE.test(userB)) {
    return null;
  }
  if (userA >= userB) {
    return null;
  }
  return [userA, userB];
}

/**
 * Parses an initial WebSocket authentication control frame:
 * `{"control":"auth","token":"..."}`.
 *
 * Returns `{ control: "auth", token }` (with `token: ""` if malformed) when
 * `control === "auth"`, or `null` for any other frame so non-auth frames sent
 * before authentication are dropped silently.
 */
export function parseAuthControlFrame(raw: string): AuthControlFrame | null {
  if (Buffer.byteLength(raw, "utf8") > MAX_FRAME_BYTES) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }

  const candidate = parsed as Record<string, unknown>;
  if (candidate.control !== "auth") {
    return null;
  }

  const token =
    typeof candidate.token === "string" && candidate.token.length <= 512
      ? candidate.token
      : "";

  return { control: "auth", token };
}

/**
 * Parses an authenticated WebSocket leave control frame:
 * `{"control":"leave","roomId":"..."}`.
 *
 * Returns `null` for any non-leave or malformed frame.
 */
export function parseLeaveControlFrame(raw: string): LeaveControlFrame | null {
  if (Buffer.byteLength(raw, "utf8") > MAX_FRAME_BYTES) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }

  const candidate = parsed as Record<string, unknown>;
  if (candidate.control !== "leave") {
    return null;
  }

  if (
    typeof candidate.roomId !== "string" ||
    candidate.roomId.trim().length === 0 ||
    candidate.roomId.length > MAX_LEAVE_ROOM_ID_LENGTH
  ) {
    return null;
  }

  return { control: "leave", roomId: candidate.roomId };
}

/**
 * Performs a structural check on an incoming raw WebSocket text frame.
 *
 * Why this exists: the blind relay must reject malformed, oversized, or
 * unroutable frames before touching room state, while never inspecting
 * ciphertext (`ct`), IVs (`iv`), wrapped keys (`wrappedKeys`), or signatures (`sig`).
 *
 * @returns Validated routing metadata, or `null` if the frame should be dropped silently.
 */
export function validateFrame(raw: string): ValidatedEnvelopeMeta | null {
  // Check UTF-8 byte length before JSON.parse so oversized frames cannot
  // trigger expensive allocations or parsing work on the server event loop.
  if (Buffer.byteLength(raw, "utf8") > MAX_FRAME_BYTES) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }

  const candidate = parsed as Record<string, unknown>;

  if (candidate.v !== 1) {
    return null;
  }

  if (typeof candidate.type !== "string" || !ALLOWED_TYPE_SET.has(candidate.type)) {
    return null;
  }

  if (typeof candidate.roomId !== "string" || !isValidIdentifier(candidate.from)) {
    return null;
  }

  if (isDmRoomId(candidate.roomId)) {
    // Direct-chat roomIds use `dm:<userA>:<userB>` (up to 68 chars for two
    // 32-char usernames) and must match canonical sorted format.
    if (!parseDmRoomId(candidate.roomId)) {
      return null;
    }
  } else if (!isValidIdentifier(candidate.roomId)) {
    return null;
  }

  return {
    v: 1,
    type: candidate.type as EnvelopeType,
    roomId: candidate.roomId,
    from: candidate.from,
  };
}
