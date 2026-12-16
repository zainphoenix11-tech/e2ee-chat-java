import type { WireEnvelope } from "./types.ts";

export type ConnectionStatus =
  | "disconnected"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "error";

export interface PresenceUpdate {
  roomId: string;
  users: string[];
}

export type ServerControlFrame =
  | {
      control: "auth-ok";
      username: string;
    }
  | {
      control: "presence";
      roomId: string;
      users: string[];
    }
  | {
      control: "error";
      reason: string;
    };

export interface WireTrafficEntry {
  direction: "sent" | "received";
  envelope: WireEnvelope;
  ts: number;
}

export type HelloEnvelopeFactory = () => WireEnvelope | Promise<WireEnvelope>;
export type EnvelopeCallback = (envelope: WireEnvelope) => void;
export type PresenceCallback = (presence: PresenceUpdate) => void;
export type StatusCallback = (status: ConnectionStatus, detail?: string) => void;
export type WireTrafficCallback = (entry: WireTrafficEntry) => void;

const INITIAL_BACKOFF_MS = 1000;
const MAX_BACKOFF_MS = 15000;

interface ActiveSession {
  roomId: string;
  userId: string;
  createHello: HelloEnvelopeFactory;
}

/**
 * Manages the authenticated browser WebSocket connection to the blind relay.
 *
 * Handshake & reconnect flow:
 * 1. Open WebSocket -> immediately send `{"control":"auth","token":...}`.
 * 2. Wait for `{"control":"auth-ok","username":...}` before emitting
 *    `"connected"` and sending the signed `"hello"` envelope.
 * 3. On transient drops, reconnect with exponential backoff (1s..15s) and
 *    re-authenticate with the stored token before re-joining the room.
 * 4. Stop reconnecting on explicit disconnect or fatal server rejections
 *    (`room-full`, `auth-failed`, `replaced`).
 */
export class WsClient {
  private socket: WebSocket | null = null;
  private url: string | null = null;
  private authToken: string | null = null;
  private isAuthenticated = false;
  private activeRooms = new Map<string, ActiveSession>();
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private intentionalClose = false;
  private rejectedReason: string | null = null;
  private status: ConnectionStatus = "disconnected";

  private envelopeListeners = new Set<EnvelopeCallback>();
  private presenceListeners = new Set<PresenceCallback>();
  private statusListeners = new Set<StatusCallback>();
  private wireTrafficListeners = new Set<WireTrafficCallback>();

  /** Opens an authenticated WebSocket connection to the relay server URL. */
  connect(url: string, authToken: string): void {
    this.clearReconnectTimer();
    this.teardownSocket();

    this.url = url;
    this.authToken = authToken;
    this.isAuthenticated = false;
    this.intentionalClose = false;
    this.rejectedReason = null;
    this.reconnectAttempt = 0;

    this.openSocket();
  }

  /**
   * Joins a room by sending a signed `"hello"` WireEnvelope provided by
   * `createHello` (once `"auth-ok"` is received) and remembers it so automatic
   * reconnects can re-authenticate and re-join all active rooms.
   */
  join(
    roomId: string,
    userId: string,
    createHello: HelloEnvelopeFactory,
  ): void {
    const session: ActiveSession = { roomId, userId, createHello };
    this.activeRooms.set(roomId, session);
    if (
      this.socket &&
      this.socket.readyState === WebSocket.OPEN &&
      this.isAuthenticated
    ) {
      void this.sendJoinHello(this.socket, session);
    }
  }

  /**
   * Leaves a single room without disconnecting from other active rooms.
   */
  leave(roomId: string): void {
    const existed = this.activeRooms.delete(roomId);
    if (
      existed &&
      this.socket &&
      this.socket.readyState === WebSocket.OPEN &&
      this.isAuthenticated
    ) {
      this.socket.send(JSON.stringify({ control: "leave", roomId }));
    }
  }

  /** Serializes and sends a WireEnvelope if authenticated and open. */
  send(envelope: WireEnvelope): boolean {
    if (
      !this.socket ||
      this.socket.readyState !== WebSocket.OPEN ||
      !this.isAuthenticated
    ) {
      return false;
    }
    this.socket.send(JSON.stringify(envelope));
    this.emitWireTraffic("sent", envelope);
    return true;
  }

  /** Intentionally closes the connection and cancels any pending reconnects. */
  disconnect(): void {
    this.intentionalClose = true;
    this.authToken = null;
    this.isAuthenticated = false;
    this.activeRooms.clear();
    this.rejectedReason = null;
    this.clearReconnectTimer();
    this.teardownSocket();
    this.emitStatus("disconnected");
  }

  onEnvelope(callback: EnvelopeCallback): () => void {
    this.envelopeListeners.add(callback);
    return () => {
      this.envelopeListeners.delete(callback);
    };
  }

  onPresence(callback: PresenceCallback): () => void {
    this.presenceListeners.add(callback);
    return () => {
      this.presenceListeners.delete(callback);
    };
  }

  onStatus(callback: StatusCallback): () => void {
    this.statusListeners.add(callback);
    callback(this.status);
    return () => {
      this.statusListeners.delete(callback);
    };
  }

  onWireTraffic(callback: WireTrafficCallback): () => void {
    this.wireTrafficListeners.add(callback);
    return () => {
      this.wireTrafficListeners.delete(callback);
    };
  }

  private openSocket(): void {
    if (!this.url || !this.authToken) {
      return;
    }

    const nextStatus: ConnectionStatus =
      this.reconnectAttempt > 0 ? "reconnecting" : "connecting";
    this.emitStatus(nextStatus);
    this.isAuthenticated = false;

    const socket = new WebSocket(this.url);
    this.socket = socket;

    socket.onopen = () => {
      // Ignore stale callbacks from sockets replaced by a newer connect() call.
      if (this.socket !== socket || !this.authToken) {
        return;
      }
      // Authenticate first; `"hello"` and `"connected"` wait for `"auth-ok"`.
      socket.send(
        JSON.stringify({
          control: "auth",
          token: this.authToken,
        }),
      );
    };

    socket.onmessage = (event) => {
      if (this.socket !== socket || typeof event.data !== "string") {
        return;
      }
      this.handleIncomingFrame(socket, event.data);
    };

    socket.onclose = () => {
      if (this.socket !== socket) {
        return;
      }
      this.socket = null;
      this.isAuthenticated = false;

      if (this.intentionalClose) {
        this.emitStatus("disconnected");
        return;
      }

      // Never retry automatically after an explicit fatal server rejection.
      if (
        this.rejectedReason === "room-full" ||
        this.rejectedReason === "auth-failed" ||
        this.rejectedReason === "replaced"
      ) {
        return;
      }

      this.scheduleReconnect();
    };

    socket.onerror = () => {
      // Browsers always emit `close` after a socket error, so reconnect
      // scheduling is handled uniformly in `onclose`.
    };
  }

  private async sendJoinHello(
    socket: WebSocket,
    session: ActiveSession,
  ): Promise<void> {
    const helloEnvelope = await session.createHello();
    if (
      this.socket !== socket ||
      this.activeRooms.get(session.roomId) !== session ||
      !this.isAuthenticated ||
      socket.readyState !== WebSocket.OPEN
    ) {
      return;
    }
    this.send(helloEnvelope);
  }

  private handleIncomingFrame(socket: WebSocket, raw: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }

    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return;
    }

    const record = parsed as Record<string, unknown>;

    if (record.control === "auth-ok") {
      if (this.socket !== socket) {
        return;
      }
      this.isAuthenticated = true;
      this.reconnectAttempt = 0;
      this.emitStatus("connected");

      for (const session of this.activeRooms.values()) {
        void this.sendJoinHello(socket, session);
      }
      return;
    }

    if (record.control === "presence") {
      if (
        typeof record.roomId === "string" &&
        Array.isArray(record.users) &&
        record.users.every((u) => typeof u === "string")
      ) {
        const update: PresenceUpdate = {
          roomId: record.roomId,
          users: record.users,
        };
        for (const listener of this.presenceListeners) {
          listener(update);
        }
      }
      return;
    }

    if (record.control === "error") {
      const reason =
        typeof record.reason === "string" ? record.reason : "unknown-error";
      if (
        reason === "room-full" ||
        reason === "auth-failed" ||
        reason === "replaced"
      ) {
        this.rejectedReason = reason;
        this.activeRooms.clear();
        this.clearReconnectTimer();
        if (reason === "auth-failed" || reason === "replaced") {
          this.authToken = null;
          this.isAuthenticated = false;
        }
      }
      this.emitStatus("error", reason);
      return;
    }

    if (
      record.v === 1 &&
      typeof record.type === "string" &&
      typeof record.roomId === "string" &&
      typeof record.from === "string"
    ) {
      const envelope = parsed as WireEnvelope;
      this.emitWireTraffic("received", envelope);
      for (const listener of this.envelopeListeners) {
        listener(envelope);
      }
    }
  }

  private scheduleReconnect(): void {
    this.clearReconnectTimer();
    const delayMs = Math.min(
      INITIAL_BACKOFF_MS * 2 ** this.reconnectAttempt,
      MAX_BACKOFF_MS,
    );
    this.reconnectAttempt += 1;
    this.emitStatus(
      "reconnecting",
      `Reconnecting in ${Math.round(delayMs / 1000)}s`,
    );

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.intentionalClose && this.authToken) {
        this.openSocket();
      }
    }, delayMs);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private teardownSocket(): void {
    if (!this.socket) {
      return;
    }
    const oldSocket = this.socket;
    this.socket = null;
    oldSocket.onopen = null;
    oldSocket.onmessage = null;
    oldSocket.onclose = null;
    oldSocket.onerror = null;
    if (
      oldSocket.readyState === WebSocket.OPEN ||
      oldSocket.readyState === WebSocket.CONNECTING
    ) {
      oldSocket.close();
    }
  }

  private emitStatus(status: ConnectionStatus, detail?: string): void {
    this.status = status;
    for (const listener of this.statusListeners) {
      listener(status, detail);
    }
  }

  private emitWireTraffic(
    direction: "sent" | "received",
    envelope: WireEnvelope,
  ): void {
    const entry: WireTrafficEntry = {
      direction,
      envelope,
      ts: Date.now(),
    };
    for (const listener of this.wireTrafficListeners) {
      listener(entry);
    }
  }
}
