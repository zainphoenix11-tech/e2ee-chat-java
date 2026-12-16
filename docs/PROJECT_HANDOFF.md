# E2EE Chat: Project Handoff (state as of 15 Dec 2026)

Purpose: lets a new chat (Claude) or the Antigravity agent continue the project without the long history.
Owner: Fayiz, CSE (AIML) student. Prefers exact step-by-step instructions with copy-paste commands and full prompt text included in every reply.

## 1. Background

- Original assignment: `docs/master_feature_specifications.md`. A **Java 17 desktop** end-to-end encrypted chat app (Swing/JavaFX, raw `java.net` sockets, `ExecutorService`, `javax.crypto` / `java.security`). Zero-trust rule: the server is a blind relay.
- A synopsis presentation (E2EE_Chat_Synopsis_Presentation.pptx) also describes it as a Java desktop messenger.
- First build was a **website** (TypeScript, Vite + React, Node.js + `ws`). It is a working demo but it is **not Java**.
- Next step: a Java "rebirth" of the whole project. See `docs/JAVA_REBIRTH_PLAN.md` (phase-by-phase prompts for Antigravity).

## 2. Environment

- Windows, PowerShell 5.1. Node v26.15.0, npm 11.21.3, Git 2.56.1. JDK Temurin 17 installed via winget (verify with `java -version` and `javac -version` in a NEW terminal).
- Web project: `C:\dev\e2ee-chat-web` (git repo). Build outside OneDrive.
- Antigravity IDE: **Ctrl + L** focuses the agent chat, **+** starts a new conversation, dropdown near the text box switches **Fast / Planning**, **Accept all** accepts file changes, **Ctrl + `** opens the terminal. Only approve agent commands that start with npm, node, npx, java, javac, dir, rg, Select-String, git.
- Run the web app: `npm run dev` in the project root, open http://localhost:5173 (use `localhost`). Ctrl + C once to stop and wait a few seconds.

## 3. Web version: what was built (all tested by the user in two browser windows)

| Phase | Feature | Status |
|---|---|---|
| 1, 1b | ARCHITECTURE.md, amended (sender signatures, 6-member rooms, key storage) | done |
| 2 | Scaffold (client Vite+React+TS, server Node+TS, concurrently) | done |
| 3 | Spec 2.1 networking: blind relay, rooms, presence, auto-reconnect | done |
| 4 | Spec 2.2 E2EE + ECDSA signatures + replay protection | done |
| 5 | Spec 3.3 fingerprints, Verify panel, key-change block, Accept/Keep old key | done |
| A1, A2 | Accounts architecture; server accounts, sessions, rate limiting, authenticated sockets | done |
| A3 | Register/login UI, persistent keys, encrypted local history | done |
| A4 | Contacts and direct chats (multi-room sockets, directory keys) | done |
| 6 | Spec 3.1 self-destruct messages + 4.1 code snippets | done |
| 7 | Spec 3.4 duress password + 3.6 Shamir vault | done |
| 8 | Spec 3.2 file sharing | done |
| 9 | Spec 4.2 whiteboard + code pad | done |

**Not built:** spec 3.5 traffic padding, 4.3 P2P/WebRTC/dead-drop, A5 offline mailbox. Deployment prompt D1 (Render) was optional and was not followed. Verify the real state with `git log --oneline`.

## 4. Web architecture facts (reference for the Java port)

- **Blind relay**: reads only `v`, `type`, `roomId`, `from`; forwards the raw frame unchanged; max frame 64 KiB; never logs contents or secrets.
- **Rooms**: group rooms max 6 members; direct rooms `dm:<a>:<b>` (lowercase usernames, sorted) max 2; one socket may be in up to 40 rooms; frames never echo back to the sender.
- **Envelope**: `{v:1, type, roomId, from, ts, expiresAt?, iv, ct, wrappedKeys{user:b64}, sig, pad?}`. Types: text, file-chunk, dummy, whiteboard, codepad, key-share, hello.
- **Crypto**: per-message hybrid encryption. Random AES-256-GCM key + 12-byte IV encrypt the payload; the AES key is wrapped per recipient with RSA-OAEP 2048 (SHA-256). Every envelope is signed with ECDSA P-256 over the fields `[v, type, roomId, from, ts, expiresAt|null, iv, ct, sorted wrappedKeys]` (pad excluded). Receivers verify the signature FIRST and drop invalid or missing ones; replay cache of the last 2000 sigs.
- **Why signatures**: RSA-OAEP only needs the recipient's public key, so anyone could forge `from` without them.
- **hello**: announces display name + RSA SPKI + ECDSA SPKI (signed). First keys seen for a peer are pinned. Different keys later = key change: peer is BLOCKED (nothing sent to or accepted from them) until the user clicks Accept new key or Keep old key. Verify panel shows old and new fingerprints for a changed peer.
- **Fingerprint**: SHA-256 over the sorted concatenation of both public keys of both users; shown as 4 groups of 4 hex characters + 6 color blocks + 6 emoji.
- **Accounts**: username `^[A-Za-z0-9_]{3,32}$`, case-insensitive. Client derives a login secret with PBKDF2-SHA-256 (310000 iterations, salt `"e2ee-auth:" + lowercase username`); the server never sees the password and hashes that secret again (scrypt). Separate vault key from the same password (random per-device salt, label "vault") encrypts local data. Sessions: random token, 12 h. Rate limit: 5 failed logins per username+IP then 5 min lock; 10 registrations per IP per hour. Only ONE active socket per account (second login replaces the first). The relay drops any frame whose `from` is not the authenticated username.
- **Identity keys**: created once at registration, stored on the device. A new device creates NEW keys (requires confirmation); contacts then see the key-change block.
- **Local storage**: per-account database; history (last 1000 per room), contacts (max 100), pinned peers, verified fingerprints, replay cache, all encrypted at rest. Self-destructing messages are never written.
- **Self-destruct**: timers Off/5s/10s/30s/1m; countdown; bytes zeroed on expiry where practical (limits documented: GC, screenshots).
- **Duress**: second password stored as salted PBKDF2 hash; at login both derivations always run; duress match wipes local data and opens a fake decoy chat with no network and no storage.
- **Shamir**: BigInt over prime 2^521 - 1, 2 <= k <= n <= 6; vault = AES-256-GCM encrypted text, key split; shares sent as key-share envelopes to ONE recipient each.
- **Files**: direct chats only, both online, 2048-byte chunks, max 256 KB, types png/jpg/gif/webp/pdf/java/py/txt, SHA-256 integrity check, session only.
- **Whiteboard / code pad**: normalized coordinates on an 800x500 board, about 30 sends per second, 16 KB cap; code pad last-writer-wins with a version counter (not a CRDT).
- **Developer panel**: "Show what the server sees" lists the last 20 raw frames (scrambled ct).

## 5. Known limits and honest notes

- Accounts are only as strong as the password. A forgotten password cannot be recovered. A new device means new keys.
- A malicious server could still serve wrong public keys at registration or lookup. Only fingerprint comparison catches that.
- Server stores only hashed login secrets and public keys. It sees metadata (who, when, size).
- Free hosting (Render) sleeps when idle and wipes accounts on restart. Hosting was dropped as optional.
- Web build cannot do UDP multicast, so P2P was never built. Java can (MulticastSocket).

## 6. Git and restore

- Web repo history includes commits per phase (phase 2 ... phase 9) and may include tags `restore-point-1`, `restore-point-2`, `restore-point-3` and a branch `new-features`. Check with `git tag` and `git branch`.
- Before the Java rebirth, a final tag `web-final` and a zip `C:\dev\e2ee-web-final-backup.zip` are created. To return to the web version: open `C:\dev\e2ee-chat-web`, run `git switch master` and `npm run dev`.
- Undo uncommitted agent work: `git restore .` then `git clean -fd`.

## 7. Working-with-the-agent lessons

- One phase per prompt, test by hand in two windows, commit after each phase.
- Tell the agent: do not start servers or open a browser, run the tests and builds, fix failures, then give manual test steps.
- Fast mode is fine for small phases; use Planning for risky ones.
- If a phase is not working after about 20 minutes: undo it, do not keep patching.

## 8. How to continue in a new chat

Paste this to the new chat together with this file:

> I am Fayiz. Read PROJECT_HANDOFF.md and JAVA_REBIRTH_PLAN.md. I am rebuilding my finished web E2EE chat as a pure Java 17 desktop project (JDK only, Swing, raw sockets) using Antigravity, phase by phase. I am on phase ___ . Give me exact step-by-step instructions with the full text of every command and prompt in the same reply.
