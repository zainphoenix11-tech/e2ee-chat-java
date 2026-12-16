/**
 * Pure whiteboard protocol logic (Spec 4.2).
 *
 * Zero React dependencies so validation, normalization, batching, stroke
 * capping, and per-sender rate limiting can be unit tested directly.
 */

export const WHITEBOARD_WIDTH = 800;
export const WHITEBOARD_HEIGHT = 500;
export const MAX_WHITEBOARD_STROKES = 2000;
export const MAX_WHITEBOARD_POINTS_PER_BATCH = 200;
export const WHITEBOARD_BATCH_INTERVAL_MS = 33;
export const MAX_WHITEBOARD_ID_LENGTH = 40;
export const MIN_WHITEBOARD_WIDTH = 1;
export const MAX_WHITEBOARD_WIDTH = 20;
export const MAX_WHITEBOARD_MESSAGE_BYTES = 16 * 1024;
export const WHITEBOARD_RATE_LIMIT_PER_SEC = 60;

export const WHITEBOARD_PRESET_COLORS = [
  "#e6edf3",
  "#ef4444",
  "#f59e0b",
  "#22c55e",
  "#3b82f6",
  "#a855f7",
  "#ec4899",
  "#06b6d4",
] as const;

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const textEncoder = new TextEncoder();

export type NormalizedPoint = [number, number];

export interface WhiteboardStroke {
  id: string;
  color: string;
  width: number;
  points: NormalizedPoint[];
}

export interface WhiteboardStrokePayload {
  op: "stroke";
  id: string;
  color: string;
  width: number;
  points: NormalizedPoint[];
}

export interface WhiteboardClearPayload {
  op: "clear";
}

export type WhiteboardPayload =
  | WhiteboardStrokePayload
  | WhiteboardClearPayload;

/**
 * Clamps a finite coordinate into `[0, 1]` and rounds to at most 4 decimals.
 */
export function clampAndRoundCoord(value: number): number {
  const clamped = Math.min(1, Math.max(0, value));
  const rounded = Math.round(clamped * 10_000) / 10_000;
  return rounded === 0 ? 0 : rounded;
}

/**
 * Converts logical/CSS canvas coordinates into normalized `[0..1]` points
 * with at most 4 decimal places so different screen sizes render identically.
 */
export function normalizeCanvasPoint(
  x: number,
  y: number,
  width = WHITEBOARD_WIDTH,
  height = WHITEBOARD_HEIGHT,
): NormalizedPoint {
  const nx = width > 0 && Number.isFinite(x) ? x / width : 0;
  const ny = height > 0 && Number.isFinite(y) ? y / height : 0;
  return [clampAndRoundCoord(nx), clampAndRoundCoord(ny)];
}

/**
 * Converts a normalized `[0..1]` point into logical `800x500` canvas pixels.
 */
export function denormalizeCanvasPoint(
  point: NormalizedPoint,
  width = WHITEBOARD_WIDTH,
  height = WHITEBOARD_HEIGHT,
): [number, number] {
  return [point[0] * width, point[1] * height];
}

/**
 * Measures UTF-8 byte length of a serialized JSON payload or raw string and
 * checks it against the 16 KB whiteboard message limit.
 */
export function isWithinWhiteboardSizeLimit(
  rawOrPayload: unknown,
  maxBytes = MAX_WHITEBOARD_MESSAGE_BYTES,
): boolean {
  try {
    const serialized =
      typeof rawOrPayload === "string"
        ? rawOrPayload
        : JSON.stringify(rawOrPayload);
    if (typeof serialized !== "string") {
      return false;
    }
    return textEncoder.encode(serialized).byteLength <= maxBytes;
  } catch {
    return false;
  }
}

/**
 * Validates and normalizes an untrusted incoming `"whiteboard"` payload.
 * Rejects unknown ops, malformed hex colors, out-of-range widths, oversized
 * IDs, NaN/Infinity coordinates, invalid point counts, and >16 KB payloads.
 */
export function validateWhiteboardPayload(
  payload: unknown,
): WhiteboardPayload | null {
  if (
    typeof payload !== "object" ||
    payload === null ||
    Array.isArray(payload)
  ) {
    return null;
  }

  if (!isWithinWhiteboardSizeLimit(payload, MAX_WHITEBOARD_MESSAGE_BYTES)) {
    return null;
  }

  const record = payload as Record<string, unknown>;
  if (record.op === "clear") {
    return { op: "clear" };
  }

  if (record.op !== "stroke") {
    return null;
  }

  const { id, color, width, points } = record;

  if (
    typeof id !== "string" ||
    id.length === 0 ||
    id.length > MAX_WHITEBOARD_ID_LENGTH
  ) {
    return null;
  }

  if (typeof color !== "string" || !HEX_COLOR_RE.test(color)) {
    return null;
  }

  if (
    typeof width !== "number" ||
    !Number.isInteger(width) ||
    width < MIN_WHITEBOARD_WIDTH ||
    width > MAX_WHITEBOARD_WIDTH
  ) {
    return null;
  }

  if (
    !Array.isArray(points) ||
    points.length < 1 ||
    points.length > MAX_WHITEBOARD_POINTS_PER_BATCH
  ) {
    return null;
  }

  const normalizedPoints: NormalizedPoint[] = [];
  for (const pt of points) {
    if (!Array.isArray(pt) || pt.length !== 2) {
      return null;
    }
    const [x, y] = pt;
    if (
      typeof x !== "number" ||
      typeof y !== "number" ||
      !Number.isFinite(x) ||
      !Number.isFinite(y)
    ) {
      return null;
    }
    normalizedPoints.push([clampAndRoundCoord(x), clampAndRoundCoord(y)]);
  }

  return {
    op: "stroke",
    id,
    color,
    width,
    points: normalizedPoints,
  };
}

/**
 * Applies a validated whiteboard payload to a board's in-memory stroke list.
 * - `"clear"` resets the stroke list to empty.
 * - `"stroke"` appends points to an existing stroke with the same `id`, or
 *   adds a new stroke and caps the list at `maxStrokes` (dropping the oldest).
 */
export function applyWhiteboardPayload(
  strokes: readonly WhiteboardStroke[],
  payload: WhiteboardPayload,
  maxStrokes = MAX_WHITEBOARD_STROKES,
): WhiteboardStroke[] {
  if (payload.op === "clear") {
    return [];
  }

  const existingIndex = strokes.findIndex((stroke) => stroke.id === payload.id);
  if (existingIndex >= 0) {
    return strokes.map((stroke, idx) =>
      idx === existingIndex
        ? { ...stroke, points: [...stroke.points, ...payload.points] }
        : stroke,
    );
  }

  const next: WhiteboardStroke[] = [
    ...strokes,
    {
      id: payload.id,
      color: payload.color,
      width: payload.width,
      points: [...payload.points],
    },
  ];

  if (next.length > maxStrokes) {
    return next.slice(next.length - maxStrokes);
  }
  return next;
}

export interface StrokeBatcherOptions {
  id: string;
  color: string;
  width: number;
  onBatch: (payload: WhiteboardStrokePayload) => void;
  intervalMs?: number;
  maxBatchPoints?: number;
}

export interface StrokeBatcher {
  readonly id: string;
  addPoint: (point: NormalizedPoint) => void;
  finish: () => void;
  cancel: () => void;
  getPendingCount: () => number;
}

/**
 * Collects pointer points for a single stroke and emits batches at most every
 * `intervalMs` (33 ms, ~30/s), each containing at most `maxBatchPoints` (200)
 * points while preserving the same stroke `id`.
 */
export function createStrokeBatcher(
  options: StrokeBatcherOptions,
): StrokeBatcher {
  const intervalMs = options.intervalMs ?? WHITEBOARD_BATCH_INTERVAL_MS;
  const maxBatchPoints =
    options.maxBatchPoints ?? MAX_WHITEBOARD_POINTS_PER_BATCH;

  let buffer: NormalizedPoint[] = [];
  let timer: ReturnType<typeof setTimeout> | null = null;
  let lastEmitAt = Number.NEGATIVE_INFINITY;
  let finished = false;
  let cancelled = false;

  function scheduleFlush(): void {
    if (cancelled || timer !== null || buffer.length === 0) {
      return;
    }
    const elapsed = Date.now() - lastEmitAt;
    const delay =
      lastEmitAt === Number.NEGATIVE_INFINITY
        ? intervalMs
        : Math.max(0, intervalMs - elapsed);

    timer = globalThis.setTimeout(() => {
      timer = null;
      flushOneBatch();
    }, delay);
  }

  function flushOneBatch(): void {
    if (cancelled || buffer.length === 0) {
      return;
    }
    const batch = buffer.splice(0, maxBatchPoints);
    lastEmitAt = Date.now();
    options.onBatch({
      op: "stroke",
      id: options.id,
      color: options.color,
      width: options.width,
      points: batch,
    });

    if (buffer.length > 0) {
      scheduleFlush();
    }
  }

  return {
    id: options.id,
    addPoint(point: NormalizedPoint): void {
      if (cancelled || finished) {
        return;
      }
      buffer.push([
        clampAndRoundCoord(point[0]),
        clampAndRoundCoord(point[1]),
      ]);
      scheduleFlush();
    },
    finish(): void {
      if (cancelled || finished) {
        return;
      }
      finished = true;
      if (buffer.length > 0) {
        scheduleFlush();
      }
    },
    cancel(): void {
      cancelled = true;
      buffer = [];
      if (timer !== null) {
        globalThis.clearTimeout(timer);
        timer = null;
      }
    },
    getPendingCount(): number {
      return buffer.length;
    },
  };
}

export interface PeerRateLimiter {
  allow: (peerId: string, now?: number) => boolean;
  reset: (peerId?: string) => void;
}

/**
 * Sliding-window per-sender incoming message rate limiter.
 * Defaults to ignoring more than 60 whiteboard messages per second from one peer.
 */
export function createPeerRateLimiter(
  maxPerWindow = WHITEBOARD_RATE_LIMIT_PER_SEC,
  windowMs = 1000,
): PeerRateLimiter {
  const timestampsByPeer = new Map<string, number[]>();

  return {
    allow(peerId: string, now = Date.now()): boolean {
      const cutoff = now - windowMs;
      const prev = timestampsByPeer.get(peerId) ?? [];
      const active = prev.filter((ts) => ts > cutoff);

      if (active.length >= maxPerWindow) {
        timestampsByPeer.set(peerId, active);
        return false;
      }

      active.push(now);
      timestampsByPeer.set(peerId, active);
      return true;
    },
    reset(peerId?: string): void {
      if (peerId === undefined) {
        timestampsByPeer.clear();
      } else {
        timestampsByPeer.delete(peerId);
      }
    },
  };
}
