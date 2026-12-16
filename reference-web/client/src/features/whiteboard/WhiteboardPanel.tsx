import { useEffect, useRef, useState, type PointerEvent } from "react";
import {
  MAX_WHITEBOARD_WIDTH,
  MIN_WHITEBOARD_WIDTH,
  WHITEBOARD_HEIGHT,
  WHITEBOARD_PRESET_COLORS,
  WHITEBOARD_WIDTH,
  createStrokeBatcher,
  denormalizeCanvasPoint,
  normalizeCanvasPoint,
  type NormalizedPoint,
  type StrokeBatcher,
  type WhiteboardStroke,
  type WhiteboardStrokePayload,
} from "../collab/whiteboard.ts";

export interface WhiteboardPanelProps {
  roomId: string;
  strokes: readonly WhiteboardStroke[];
  clearedBy: string | null;
  hasConnectedPeers: boolean;
  onLocalStrokePoint: (
    roomId: string,
    strokeId: string,
    color: string,
    width: number,
    point: NormalizedPoint,
  ) => void;
  onSendStrokeBatch: (
    roomId: string,
    payload: WhiteboardStrokePayload,
  ) => void;
  onClearBoard: (roomId: string) => void;
}

export function WhiteboardPanel({
  roomId,
  strokes,
  clearedBy,
  hasConnectedPeers,
  onLocalStrokePoint,
  onSendStrokeBatch,
  onClearBoard,
}: WhiteboardPanelProps) {
  const [color, setColor] = useState<string>(WHITEBOARD_PRESET_COLORS[0]);
  const [width, setWidth] = useState<number>(3);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const batcherRef = useRef<StrokeBatcher | null>(null);
  const activePointerIdRef = useRef<number | null>(null);
  const activeStrokeIdRef = useRef<string | null>(null);
  const strokeCounterRef = useRef(0);

  // Finish any active stroke batcher cleanly when switching rooms or unmounting.
  useEffect(() => {
    return () => {
      batcherRef.current?.finish();
      batcherRef.current = null;
      activePointerIdRef.current = null;
      activeStrokeIdRef.current = null;
    };
  }, [roomId]);

  // Redraw the fixed 800x500 logical canvas whenever the stroke list changes.
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) {
      return;
    }
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      return;
    }

    ctx.clearRect(0, 0, WHITEBOARD_WIDTH, WHITEBOARD_HEIGHT);
    ctx.fillStyle = "#0b0f14";
    ctx.fillRect(0, 0, WHITEBOARD_WIDTH, WHITEBOARD_HEIGHT);

    for (const stroke of strokes) {
      if (stroke.points.length === 0) {
        continue;
      }
      ctx.strokeStyle = stroke.color;
      ctx.fillStyle = stroke.color;
      ctx.lineWidth = stroke.width;
      ctx.lineCap = "round";
      ctx.lineJoin = "round";

      if (stroke.points.length === 1) {
        const [x, y] = denormalizeCanvasPoint(
          stroke.points[0],
          WHITEBOARD_WIDTH,
          WHITEBOARD_HEIGHT,
        );
        ctx.beginPath();
        ctx.arc(x, y, Math.max(1, stroke.width / 2), 0, Math.PI * 2);
        ctx.fill();
        continue;
      }

      const [startX, startY] = denormalizeCanvasPoint(
        stroke.points[0],
        WHITEBOARD_WIDTH,
        WHITEBOARD_HEIGHT,
      );
      ctx.beginPath();
      ctx.moveTo(startX, startY);
      for (let i = 1; i < stroke.points.length; i += 1) {
        const [px, py] = denormalizeCanvasPoint(
          stroke.points[i],
          WHITEBOARD_WIDTH,
          WHITEBOARD_HEIGHT,
        );
        ctx.lineTo(px, py);
      }
      ctx.stroke();
    }
  }, [strokes]);

  function getNormalizedPointerPoint(
    event: PointerEvent<HTMLCanvasElement>,
  ): NormalizedPoint {
    const canvas = event.currentTarget;
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    return normalizeCanvasPoint(
      x,
      y,
      rect.width > 0 ? rect.width : WHITEBOARD_WIDTH,
      rect.height > 0 ? rect.height : WHITEBOARD_HEIGHT,
    );
  }

  function handlePointerDown(event: PointerEvent<HTMLCanvasElement>): void {
    if (event.button !== 0 && event.pointerType === "mouse") {
      return;
    }
    if (activePointerIdRef.current !== null) {
      return;
    }

    try {
      event.currentTarget.setPointerCapture(event.pointerId);
    } catch {
      // Ignore if pointer capture is unsupported in synthetic environments.
    }

    strokeCounterRef.current += 1;
    const strokeId = `${Date.now().toString(36)}-${strokeCounterRef.current.toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    const point = getNormalizedPointerPoint(event);
    const targetRoomId = roomId;

    activePointerIdRef.current = event.pointerId;
    activeStrokeIdRef.current = strokeId;

    batcherRef.current = createStrokeBatcher({
      id: strokeId,
      color,
      width,
      onBatch: (payload) => {
        onSendStrokeBatch(targetRoomId, payload);
      },
    });

    onLocalStrokePoint(targetRoomId, strokeId, color, width, point);
    batcherRef.current.addPoint(point);
  }

  function handlePointerMove(event: PointerEvent<HTMLCanvasElement>): void {
    if (activePointerIdRef.current !== event.pointerId) {
      return;
    }
    const strokeId = activeStrokeIdRef.current;
    const batcher = batcherRef.current;
    if (!strokeId || !batcher) {
      return;
    }

    const point = getNormalizedPointerPoint(event);
    onLocalStrokePoint(roomId, strokeId, color, width, point);
    batcher.addPoint(point);
  }

  function finishActiveStroke(event: PointerEvent<HTMLCanvasElement>): void {
    if (activePointerIdRef.current !== event.pointerId) {
      return;
    }
    try {
      if (event.currentTarget.hasPointerCapture(event.pointerId)) {
        event.currentTarget.releasePointerCapture(event.pointerId);
      }
    } catch {
      // Ignore release errors when pointer capture was not active.
    }
    batcherRef.current?.finish();
    batcherRef.current = null;
    activePointerIdRef.current = null;
    activeStrokeIdRef.current = null;
  }

  function handleClear(): void {
    batcherRef.current?.cancel();
    batcherRef.current = null;
    activePointerIdRef.current = null;
    activeStrokeIdRef.current = null;
    onClearBoard(roomId);
  }

  return (
    <section className="collab-panel whiteboard-panel" aria-label="Whiteboard">
      <div className="collab-toolbar">
        <div className="collab-toolbar-group" role="group" aria-label="Colors">
          {WHITEBOARD_PRESET_COLORS.map((preset) => (
            <button
              key={preset}
              type="button"
              className={`wb-color-swatch ${color === preset ? "active" : ""}`}
              style={{ backgroundColor: preset }}
              aria-label={`Color ${preset}`}
              aria-pressed={color === preset}
              onClick={() => setColor(preset)}
            />
          ))}
        </div>

        <label className="wb-width-control">
          <span>Width</span>
          <input
            type="range"
            min={MIN_WHITEBOARD_WIDTH}
            max={MAX_WHITEBOARD_WIDTH}
            step={1}
            value={width}
            aria-label="Stroke width"
            onChange={(e) => setWidth(Number(e.target.value))}
          />
          <span className="wb-width-value">{width}px</span>
        </label>

        <div className="collab-toolbar-actions">
          <button
            type="button"
            className="btn-secondary btn-compact"
            onClick={handleClear}
          >
            Clear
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
            Live sync (800x500 normalized canvas)
          </span>
        )}
        {clearedBy && (
          <span className="collab-meta-note">{`Cleared by ${clearedBy}`}</span>
        )}
      </div>

      <div className="wb-canvas-wrap">
        <canvas
          ref={canvasRef}
          className="wb-canvas"
          width={WHITEBOARD_WIDTH}
          height={WHITEBOARD_HEIGHT}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={finishActiveStroke}
          onPointerCancel={finishActiveStroke}
        />
      </div>
    </section>
  );
}
