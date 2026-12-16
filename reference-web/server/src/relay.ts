import { WebSocket, type RawData, type WebSocketServer } from "ws";
import type { SessionStore } from "./accounts/sessions.js";
import {
  isDmRoomId,
  MAX_FRAME_BYTES,
  parseAuthControlFrame,
  parseDmRoomId,
  parseLeaveControlFrame,
  validateFrame,
} from "./validator.js";

/**
 * Fixed-size traffic padding frames (Step 3.5) cap wrappedKeys overhead at
 * 6 recipients, so the relay enforces a strict 6-member ceiling per group room.
 */
export const MAX_ROOM_MEMBERS = 6;
export const MAX_DM_MEMBERS = 2;
export const MAX_ROOMS_PER_SOCKET = 40;
export const DEFAULT_AUTH_TIMEOUT_MS = 5000;
export const DEFAULT_SESSION_RENEW_INTERVAL_MS = 60_000;

interface AuthState {
  username: string;
  token: string;
}

export interface AttachRelayOptions {
  sessionStore: SessionStore;
  authTimeoutMs?: number;
  sessionRenewIntervalMs?: number;
}

function rawDataByteLength(data: RawData): number {
  if (typeof data === "string") {
    return Buffer.byteLength(data, "utf8");
  }
  if (Array.isArray(data)) {
    return data.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  }
  return data.byteLength;
}

function rawDataToUtf8(data: RawData): string {
  if (typeof data === "string") {
    return data;
  }
  if (Array.isArray(data)) {
    return Buffer.concat(data).toString("utf8");
  }
  if (data instanceof ArrayBuffer) {
    return Buffer.from(data).toString("utf8");
  }
  return data.toString("utf8");
}

function sendControlAndClose(
  socket: WebSocket,
  payload: Record<string, unknown>,
): void {
  const frame = JSON.stringify(payload);
  if (socket.readyState === WebSocket.OPEN) {
    socket.send(frame, () => {
      socket.close();
    });
  } else if (socket.readyState === WebSocket.CONNECTING) {
    socket.close();
  }
}

/**
 * Attaches the zero-knowledge blind relay handlers to a WebSocketServer.
 *
 * Security & privacy invariants:
 * - Every socket must authenticate with a valid session token within 5 seconds
 *   before any room state or envelope forwarding is allowed.
 * - Only one active socket is permitted per canonical username; authenticating a
 *   second socket replaces and closes the older one.
 * - Outgoing `from` must match the authenticated username, preventing sender
 *   spoofing at the relay layer.
 * - Room state lives strictly in volatile memory; message contents are never
 *   logged, parsed beyond routing fields, or mutated.
 */
export function attachRelay(
  wss: WebSocketServer,
  options: AttachRelayOptions,
): void {
  const authTimeoutMs = options.authTimeoutMs ?? DEFAULT_AUTH_TIMEOUT_MS;
  const sessionRenewIntervalMs =
    options.sessionRenewIntervalMs ?? DEFAULT_SESSION_RENEW_INTERVAL_MS;

  const rooms = new Map<string, Set<WebSocket>>();
  const socketRooms = new Map<WebSocket, Set<string>>();
  const authStates = new Map<WebSocket, AuthState>();
  const activeUsers = new Map<string, WebSocket>();
  const authTimers = new Map<WebSocket, ReturnType<typeof setTimeout>>();

  // Periodically renew sessions for users keeping an open WebSocket so active
  // connections are not logged out at the 12-hour mark.
  const renewTimer =
    sessionRenewIntervalMs > 0
      ? setInterval(() => {
          for (const state of authStates.values()) {
            options.sessionStore.renewSession(state.token);
          }
        }, sessionRenewIntervalMs)
      : null;
  renewTimer?.unref();

  wss.on("close", () => {
    if (renewTimer) {
      clearInterval(renewTimer);
    }
    for (const timer of authTimers.values()) {
      clearTimeout(timer);
    }
    authTimers.clear();
  });

  function clearAuthTimer(socket: WebSocket): void {
    const timer = authTimers.get(socket);
    if (timer) {
      clearTimeout(timer);
      authTimers.delete(socket);
    }
  }

  function broadcastPresence(roomId: string): void {
    const room = rooms.get(roomId);
    if (!room) {
      return;
    }

    const users: string[] = [];
    for (const member of room) {
      const state = authStates.get(member);
      if (state) {
        users.push(state.username);
      }
    }

    const presenceFrame = JSON.stringify({
      control: "presence",
      roomId,
      users,
    });

    for (const member of room) {
      if (member.readyState === WebSocket.OPEN) {
        member.send(presenceFrame);
      }
    }
  }

  function forwardToPeers(
    roomId: string,
    sender: WebSocket,
    rawFrame: string,
  ): void {
    const room = rooms.get(roomId);
    if (!room) {
      return;
    }

    // Never echo back to the sender; clients render their own outgoing state
    // locally and only need envelopes from other peers.
    for (const peer of room) {
      if (peer !== sender && peer.readyState === WebSocket.OPEN) {
        peer.send(rawFrame);
      }
    }
  }

  function leaveRoom(socket: WebSocket, roomId: string): void {
    const joined = socketRooms.get(socket);
    if (!joined || !joined.delete(roomId)) {
      return;
    }
    if (joined.size === 0) {
      socketRooms.delete(socket);
    }

    const room = rooms.get(roomId);
    if (!room) {
      return;
    }

    room.delete(socket);
    if (room.size === 0) {
      // Prune empty rooms immediately so ephemeral room IDs cannot leak memory.
      rooms.delete(roomId);
      return;
    }

    broadcastPresence(roomId);
  }

  function leaveAllRooms(socket: WebSocket): void {
    const joined = socketRooms.get(socket);
    if (!joined) {
      return;
    }
    const roomIds = Array.from(joined);
    socketRooms.delete(socket);

    for (const roomId of roomIds) {
      const room = rooms.get(roomId);
      if (!room) {
        continue;
      }
      room.delete(socket);
      if (room.size === 0) {
        rooms.delete(roomId);
      } else {
        broadcastPresence(roomId);
      }
    }
  }

  function cleanupSocket(socket: WebSocket): void {
    clearAuthTimer(socket);
    leaveAllRooms(socket);

    const authState = authStates.get(socket);
    if (authState) {
      authStates.delete(socket);
      // Only clear the activeUsers entry if it still points to this socket
      // (a replacement socket may have already taken ownership of the slot).
      if (activeUsers.get(authState.username) === socket) {
        activeUsers.delete(authState.username);
      }
    }
  }

  wss.on("connection", (socket) => {
    const timeout = setTimeout(() => {
      authTimers.delete(socket);
      if (!authStates.has(socket)) {
        socket.close();
      }
    }, authTimeoutMs);
    timeout.unref();
    authTimers.set(socket, timeout);

    socket.on("message", (data, isBinary) => {
      // Wire envelopes and auth control frames are always UTF-8 JSON text;
      // drop binary frames and oversized buffers before allocating strings.
      if (isBinary || rawDataByteLength(data) > MAX_FRAME_BYTES) {
        return;
      }

      const raw = rawDataToUtf8(data);
      const authState = authStates.get(socket);

      if (!authState) {
        const authFrame = parseAuthControlFrame(raw);
        if (!authFrame) {
          // Drop any non-auth message silently until the socket authenticates.
          return;
        }

        clearAuthTimer(socket);
        const session = options.sessionStore.validateSession(authFrame.token);
        if (!session) {
          sendControlAndClose(socket, {
            control: "error",
            reason: "auth-failed",
          });
          return;
        }

        // Enforce one active socket per account: kick the older socket before
        // binding the new one so two simultaneous sessions under the same
        // canonical username cannot exist.
        const existingSocket = activeUsers.get(session.username);
        if (existingSocket && existingSocket !== socket) {
          cleanupSocket(existingSocket);
          sendControlAndClose(existingSocket, {
            control: "error",
            reason: "replaced",
          });
        }

        activeUsers.set(session.username, socket);
        authStates.set(socket, {
          username: session.username,
          token: authFrame.token,
        });
        options.sessionStore.renewSession(authFrame.token);

        if (socket.readyState === WebSocket.OPEN) {
          socket.send(
            JSON.stringify({
              control: "auth-ok",
              username: session.username,
            }),
          );
        }
        return;
      }

      // Renew session while the user actively exchanges frames over WebSocket.
      const renewed = options.sessionStore.renewSession(authState.token);
      if (!renewed) {
        cleanupSocket(socket);
        sendControlAndClose(socket, {
          control: "error",
          reason: "auth-failed",
        });
        return;
      }

      const leaveFrame = parseLeaveControlFrame(raw);
      if (leaveFrame) {
        leaveRoom(socket, leaveFrame.roomId);
        return;
      }

      const meta = validateFrame(raw);
      if (!meta) {
        return;
      }

      // Bind sender identity strictly to the authenticated session username so
      // a logged-in client cannot spoof another user's `from` field.
      if (meta.from !== authState.username) {
        return;
      }

      // Direct chats (`dm:<userA>:<userB>`) may only be joined or messaged by
      // one of the two named participants.
      const isDm = isDmRoomId(meta.roomId);
      if (isDm) {
        const participants = parseDmRoomId(meta.roomId);
        if (!participants || !participants.includes(authState.username)) {
          return;
        }
      }

      let joined = socketRooms.get(socket);
      if (joined?.has(meta.roomId)) {
        forwardToPeers(meta.roomId, socket, raw);
        return;
      }

      // Cap the number of rooms a single socket can join simultaneously;
      // joins beyond MAX_ROOMS_PER_SOCKET are dropped silently.
      if (joined && joined.size >= MAX_ROOMS_PER_SOCKET) {
        return;
      }

      const maxMembers = isDm ? MAX_DM_MEMBERS : MAX_ROOM_MEMBERS;
      let room = rooms.get(meta.roomId);
      if (room && room.size >= maxMembers) {
        sendControlAndClose(socket, {
          control: "error",
          reason: "room-full",
        });
        return;
      }

      if (!room) {
        room = new Set<WebSocket>();
        rooms.set(meta.roomId, room);
      }

      if (!joined) {
        joined = new Set<string>();
        socketRooms.set(socket, joined);
      }

      room.add(socket);
      joined.add(meta.roomId);

      // Forward the initial "hello" (or first valid frame) unchanged to peers
      // already in the room, then update everyone's presence list.
      forwardToPeers(meta.roomId, socket, raw);
      broadcastPresence(meta.roomId);
    });

    socket.on("close", () => {
      cleanupSocket(socket);
    });
  });
}
