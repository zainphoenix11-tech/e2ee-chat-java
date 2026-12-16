import http from "node:http";
import { pathToFileURL } from "node:url";
import { WebSocketServer } from "ws";
import { createHttpHandler } from "./accounts/api.js";
import { AuthRateLimiter } from "./accounts/rateLimit.js";
import { SessionStore } from "./accounts/sessions.js";
import {
  createAccountStore,
  JsonFileAccountStore,
  type AccountStore,
} from "./accounts/store.js";
import { attachRelay } from "./relay.js";

export const DEFAULT_PORT = 8080;

export interface RelayServerOptions {
  accountStore?: AccountStore;
  sessionStore?: SessionStore;
  rateLimiter?: AuthRateLimiter;
  dataDir?: string;
  inMemoryStore?: boolean;
  allowedOrigin?: string;
  authTimeoutMs?: number;
  sessionRenewIntervalMs?: number;
  now?: () => number;
}

export interface RelayServer {
  server: http.Server;
  wss: WebSocketServer;
  accountStore: AccountStore;
  sessionStore: SessionStore;
  rateLimiter: AuthRateLimiter;
}

/**
 * Creates the HTTP API/health endpoint and WebSocketServer bootstrap without
 * binding to a port immediately, allowing deterministic testing.
 */
export function createRelayServer(
  options: RelayServerOptions = {},
): RelayServer {
  const ownsAccountStore = !options.accountStore;
  const ownsSessionStore = !options.sessionStore;
  const accountStore =
    options.accountStore ?? new JsonFileAccountStore(":memory:");
  const sessionStore =
    options.sessionStore ?? new SessionStore({ now: options.now });
  const rateLimiter =
    options.rateLimiter ?? new AuthRateLimiter({ now: options.now });

  const server = http.createServer(
    createHttpHandler({
      accountStore,
      sessionStore,
      rateLimiter,
      allowedOrigin: options.allowedOrigin,
      now: options.now,
    }),
  );

  const wss = new WebSocketServer({ server });
  attachRelay(wss, {
    sessionStore,
    authTimeoutMs: options.authTimeoutMs,
    sessionRenewIntervalMs: options.sessionRenewIntervalMs,
  });

  wss.on("connection", (socket) => {
    socket.on("error", (err) => {
      console.error("WebSocket client error:", err.message);
    });
  });

  wss.on("close", () => {
    if (ownsSessionStore) {
      sessionStore.close();
    }
    if (ownsAccountStore) {
      void accountStore.close();
    }
  });

  return { server, wss, accountStore, sessionStore, rateLimiter };
}

export async function startServer(
  port: number = DEFAULT_PORT,
  options: RelayServerOptions = {},
): Promise<RelayServer> {
  const ownsAccountStore = !options.accountStore;
  const accountStore =
    options.accountStore ??
    (await createAccountStore({
      dataDir: options.dataDir,
      inMemory: options.inMemoryStore,
    }));

  const relay = createRelayServer({
    ...options,
    accountStore,
  });

  if (ownsAccountStore) {
    relay.wss.on("close", () => {
      void accountStore.close();
    });
  }

  return new Promise((resolve) => {
    relay.server.listen(port, () => {
      console.log("server ready");
      resolve(relay);
    });
  });
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntrypoint) {
  const port = process.env.PORT ? Number(process.env.PORT) : DEFAULT_PORT;
  void startServer(port);
}
