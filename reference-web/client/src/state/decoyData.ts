import type { StoredChatMessage, StoredContact } from "../storage/index.ts";

/**
 * Generates harmless decoy contacts and conversation history for duress mode.
 *
 * Security & isolation rules:
 * - Held strictly in volatile React memory; NEVER written to IndexedDB,
 *   localStorage, or sessionStorage, and NEVER sent over the network.
 * - Never calls `crypto.subtle` or `crypto.getRandomValues`.
 * - Avoids any "duress" or "decoy" wording so the UI looks identical to a
 *   normal offline account session.
 */

export interface DecoySessionData {
  username: string;
  contacts: StoredContact[];
  roomHistories: Record<string, StoredChatMessage[]>;
  verifiedPeers: Record<string, boolean>;
  initialRoomId: string;
}

function makeDmRoomId(userA: string, userB: string): string {
  const a = userA.trim().toLowerCase();
  const b = userB.trim().toLowerCase();
  const [first, second] = a < b ? [a, b] : [b, a];
  return `dm:${first}:${second}`;
}

export function createDecoySessionData(
  usernameInput: string,
  nowMs: number = Date.now(),
): DecoySessionData {
  const username = usernameInput.trim().toLowerCase();
  const minute = 60_000;
  const hour = 60 * minute;

  const contacts: StoredContact[] = [
    {
      username: "mum",
      directoryKeys: {
        rsaSpkiB64: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmum",
        ecdsaSpkiB64: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmum",
      },
      addedAt: nowMs - 14 * 24 * hour,
    },
    {
      username: "ravi",
      directoryKeys: {
        rsaSpkiB64: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAravi",
        ecdsaSpkiB64: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEravi",
      },
      addedAt: nowMs - 10 * 24 * hour,
    },
    {
      username: "study_group",
      directoryKeys: {
        rsaSpkiB64: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAstudy",
        ecdsaSpkiB64: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEstudy",
      },
      addedAt: nowMs - 7 * 24 * hour,
    },
  ];

  const mumRoom = makeDmRoomId(username, "mum");
  const raviRoom = makeDmRoomId(username, "ravi");
  const studyRoom = makeDmRoomId(username, "study_group");

  const roomHistories: Record<string, StoredChatMessage[]> = {
    [mumRoom]: [
      {
        id: "msg-101",
        from: "mum",
        text: "Hey, are you coming home for dinner on Sunday?",
        ts: nowMs - 5 * hour,
        isOwn: false,
      },
      {
        id: "msg-102",
        from: username,
        text: "Yes! Should I pick up bread or fruit on the way?",
        ts: nowMs - 4 * hour - 42 * minute,
        isOwn: true,
      },
      {
        id: "msg-103",
        from: "mum",
        text: "Just some bananas and milk please. See you around 6.",
        ts: nowMs - 4 * hour - 35 * minute,
        isOwn: false,
      },
    ],
    [raviRoom]: [
      {
        id: "msg-201",
        from: "ravi",
        text: "Did you finish the lab 3 writeup yet?",
        ts: nowMs - 2 * hour - 20 * minute,
        isOwn: false,
      },
      {
        id: "msg-202",
        from: username,
        text: "Almost done, just formatting the last table. Grabbing coffee after.",
        ts: nowMs - 2 * hour - 10 * minute,
        isOwn: true,
      },
      {
        id: "msg-203",
        from: "ravi",
        text: "Nice, ping me when you're free tomorrow morning.",
        ts: nowMs - 95 * minute,
        isOwn: false,
      },
    ],
    [studyRoom]: [
      {
        id: "msg-301",
        from: "study_group",
        text: "Reminder: midterm review session moved to room 204 at 3pm.",
        ts: nowMs - 26 * hour,
        isOwn: false,
      },
      {
        id: "msg-302",
        from: username,
        text: "Got it, bringing my notes from chapter 4 and 5.",
        ts: nowMs - 25 * hour - 40 * minute,
        isOwn: true,
      },
      {
        id: "msg-303",
        from: "study_group",
        text: "Thanks! Let's review the practice sheet first.",
        ts: nowMs - 25 * hour - 15 * minute,
        isOwn: false,
      },
    ],
  };

  return {
    username,
    contacts,
    roomHistories,
    verifiedPeers: {
      mum: true,
      ravi: true,
      study_group: false,
    },
    initialRoomId: mumRoom,
  };
}
