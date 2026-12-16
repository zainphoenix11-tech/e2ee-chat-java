import { afterEach, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { startServer, type RelayServer } from "./index.js";

describe("relay server bootstrap", () => {
  let relay: RelayServer | undefined;

  afterEach(async () => {
    if (relay) {
      await new Promise<void>((resolve) => {
        relay?.wss.close(() => {
          relay?.server.close(() => resolve());
        });
      });
      relay = undefined;
    }
  });

  it("responds on /health and accepts WebSocket connections", async () => {
    relay = await startServer(0, { inMemoryStore: true });
    const address = relay.server.address();
    if (!address || typeof address === "string") {
      throw new Error("Expected server to bind to an ephemeral TCP port");
    }

    const res = await fetch(`http://127.0.0.1:${address.port}/health`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ status: "ok" });

    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${address.port}`);
      ws.on("open", () => {
        ws.close();
        resolve();
      });
      ws.on("error", reject);
    });
  });
});
