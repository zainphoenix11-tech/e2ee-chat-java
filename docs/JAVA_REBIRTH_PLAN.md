# Java Rebirth Plan: E2EE Chat as a pure Java 17 desktop project

Goal: rebuild the finished web app (see PROJECT_HANDOFF.md) as a Java desktop project that follows `master_feature_specifications.md`: raw `java.net` sockets, `ExecutorService`, Swing UI, `javax.crypto` / `java.security` only.

How to use: each phase below has a short prompt template. Open a NEW Antigravity conversation per phase, paste the template with the phase id filled in, test by hand, commit, then go to the next phase.

Template (replace Jx):

    Read docs/JAVA_REBIRTH_PLAN.md (the "Global rules" section and the section for Phase Jx) and docs/ARCHITECTURE_JAVA.md if it exists, then implement Phase Jx exactly as described. Work quickly with no questions. Do not start any GUI app or long-running server. Run build.ps1 and test.ps1, fix every failure, then give me at most 6 exact manual test steps. Do not commit.

Stop points: after J2 you have a working Java E2EE chat; after J4 a real account-based app; after J7 the core security feature set; J8 to J13 are extras in value order.

## Global rules (apply to every phase)

1. **JDK only.** Java 17, no Maven/Gradle, no third-party libraries. Crypto = `javax.crypto` / `java.security`; networking = `java.net`; UI = Swing; JSON is not used.
2. **Layout.** `src/com/e2ee/{common,crypto,server,client,client/ui,client/store,test}/`. Scripts at the project root: `build.ps1` (javac --release 17 -d out all sources), `test.ps1` (build, then run `com.e2ee.test.AllTests`), `run-server.ps1 [port]`, `run-client.ps1`. Tests use a tiny built-in assertion helper (no JUnit). Every phase adds tests. `reference-web/` holds the finished TypeScript version for behavior parity; read it, never modify it, never compile it.
3. **Wire protocol (binary, over raw TCP, default port 9090).** Frame = 4-byte big-endian length + payload, payload max 64 KiB. First payload byte: `0x01` CONTROL or `0x02` ENVELOPE.
   - ENVELOPE fields in this exact order via `DataOutputStream`: version byte (1), type (UTF string), roomId, from, ts (long), expiresAt (long, 0 = none), iv (length-prefixed bytes), ct (bytes), wrappedKeys (int count, then pairs userId + bytes, sorted by userId), sig (bytes), pad (bytes).
   - **Signature input** = the bytes of every field EXCEPT sig and pad, written in the same order and encoding (deterministic).
   - CONTROL = op (UTF) + int count + string key/value pairs. Binary values are Base64 strings.
   - The relay parses only type, roomId and from, and forwards the ORIGINAL frame bytes unchanged. It never reads iv, ct, wrappedKeys or sig.
4. **Crypto.** RSA-OAEP 2048 with explicit `OAEPParameterSpec` (SHA-256, MGF1 SHA-256). AES-256-GCM, fresh random 12-byte IV per message, 128-bit tag. ECDSA P-256 (`SHA256withECDSA`) signature on every envelope; verify FIRST, drop invalid ones. Replay cache of the last 2000 signatures. Fingerprint = SHA-256 over the sorted concatenation of both public keys of both users. Password work = `PBKDF2WithHmacSHA256`. `SecureRandom` only. Constant-time comparisons (`MessageDigest.isEqual`).
5. **Concurrency.** Server: `ServerSocket` accept loop + `ExecutorService` + one `ClientHandler` per connection. Client: a reader thread; Swing updates only on the EDT (`SwingUtilities.invokeLater`). Thread-safe collections.
6. **Security hygiene.** Never log message contents, passwords, login secrets, tokens or keys. Validate and size-limit every input. Zero byte arrays holding secrets after use where practical.
7. **Honest notes in code comments.** A JVM cannot make keys non-extractable, so private keys are stored encrypted in a file. Base build has no TLS on the socket.
8. **UI.** Swing, dark theme set manually through `UIManager` colors, no emoji (Swing renders them badly): fingerprints use 6 color blocks + 6 words from a fixed 64-word list.
9. **Comments.** Short why-oriented comments; students will present this code.
10. **Phase ending.** `build.ps1` and `test.ps1` pass, then give at most 6 manual test steps (two or three client windows on one PC). Do not commit; the user commits.

## Phase J0: Skeleton (10 min)
Create the folder layout, the four PowerShell scripts, the test helper (`TestRunner`, `AllTests`) with one smoke test, `README.md`, and `docs/ARCHITECTURE_JAVA.md` summarizing the Global rules plus a table mapping each spec section (2.1 to 4.3) to its planned package and class. Check `java -version` is 17 or higher.

## Phase J1: Networking, spec 2.1 (25 min)
`common`: `FrameIO` (read/write frames with size limits), `Envelope` (all fields, serialize/parse), `Control`. `server`: `ChatServer` (accept loop, `ExecutorService`), `ClientHandler`, `RoomRegistry`. Rules: group rooms max 6, rooms named `dm:` max 2 (reserved for later), a connection may join up to 40 rooms by sending a JOIN control, presence control frames per room on join/leave/disconnect, frames never echoed back to the sender, invalid or oversize frames dropped silently, raw bytes forwarded unchanged. `client`: `ChatClient` with a reader thread, listener callbacks, auto-reconnect backoff 1, 2, 4, 8, then 15 seconds. UI: connect window (host, port, name, room) and a plain-text chat window. The plaintext is TEMPORARY and marked as such. Tests (real sockets on port 0): delivery, no echo, room isolation, 7th join rejected, invalid and oversize frames dropped, byte-identical forwarding, presence.

## Phase J2: E2EE, spec 2.2 (30 min)
`crypto`: `Rsa`, `Aes`, `Signing`, `EnvelopeCrypto` (`encryptForRecipients`, `open`), `Keybook` (pinned peer keys), `ReplayCache`. Hello envelope announces display name + RSA public key + ECDSA public key (signed); each side answers a new peer's hello once. Replace the temporary plaintext. Add a "What the server sees" window listing the last 20 raw frames (ct truncated, wrapped user ids). A hello with different keys for a pinned peer never replaces the pinned keys (record a key-change event for J3). Tests: 1:1 and 3-person round trips, a third user without a wrapped key cannot decrypt, tampered ct/iv/wrappedKeys rejected, forged `from` dropped, replayed envelope dropped, key-change recorded.

## Phase J3: Fingerprints and MITM alerts, spec 3.3 (20 min)
`crypto/Fingerprint`: 4 groups of 4 hex characters, 6 color blocks, 6 words. Verify dialog per peer with explanatory text, "Mark as verified" (in memory for now), verified badge. Key change: the peer becomes BLOCKED (nothing encrypted for them, everything from them dropped), a red banner shows OLD and NEW fingerprints with "Accept new key" and "Keep old key". The Verify dialog works for blocked peers. Tests: identical fingerprint on both sides, changes when a key changes, blocked peers excluded and ignored, accept restores messaging, verified status resets when the fingerprint changes.

## Phase J4: Accounts and local encrypted storage (40 min)
Server: `AccountStore` (file in `server-data/`, atomic writes), PBKDF2 hash with random salt of the client login secret, session tokens, AUTH control before anything else (5 s timeout), relay drops frames whose `from` is not the authenticated username, one active connection per account (the older one gets a "replaced" error), rate limit: 5 failed logins per username+IP then 5 min lock plus 20 per hour per username, REGISTER / LOGIN / LOGOUT / LOOKUP_KEYS / REPLACE_KEYS ops. Usernames `^[A-Za-z0-9_]{3,32}$`, case-insensitive. Client: login secret = PBKDF2(password, "e2ee-auth:" + lowercase username, 310000 iterations); the password never leaves the client. Per-account directory `%USERPROFILE%\.e2ee-chat\<username>\` holding private keys, history (last 1000 per room), pinned peers, verified fingerprints and replay cache, all AES-GCM encrypted under a separate vault key (PBKDF2 with a random salt and the label "vault"). Login, register and new-device screens (new device creates new keys only after confirmation). Tests: duplicate names rejected, wrong password and unknown user give the same error, lockout with an injectable clock, spoofed `from` dropped, second login replaces the first, wrong vault password fails, data survives logout/login.

## Phase J5: Contacts and direct chats (30 min)
Encrypted contact list (max 100), add by username with a LOOKUP_KEYS directory check (keys from the server are NOT trusted: a hello that differs from them blocks the peer), `dm:<a>:<b>` rooms auto-joined for every contact, sidebar with online dots, unread counts, Verified badge and Verify button, restored history, per-peer (not per-room) pinned keys and key-change state, remove contact. Offline contacts: show a clear message and disable sending. Tests: directory mismatch blocks, history restores, peer state shared across rooms.

## Phase J6: Self-destruct 3.1 + code snippets 4.1 (20 min)
Timer choice Off/5s/10s/30s/1m sets `expiresAt` (inside the signature); one `javax.swing.Timer` ticks the countdown; expired messages are removed from the UI and their `byte[]` zeroed; messages with `expiresAt` are never persisted and are dropped if already expired. `JTextPane` renderer for fenced code blocks (and clear unfenced code) with line numbers, a Java/Python/JavaScript tokenizer written from scratch, and a Copy button. Tests: expiry logic, never persisted, tokenizer, detection.

## Phase J7: Duress password 3.4 + Shamir vault 3.6 (25 min)
Duress: second password stored only as a salted PBKDF2 hash; at login BOTH derivations always run; a duress match deletes the account directory and opens a decoy chat (fake contacts and history, no network, no storage). Shamir: `BigInteger` over p = 2^521 - 1, `split(secret, n, k)` and `combine(shares)` with Lagrange interpolation, 2 <= k <= n <= 6; a vault encrypts text with AES-256-GCM and splits the key; shares are sent as `key-share` envelopes wrapped for ONE recipient each; unlock UI takes the vault and K shares. Tests: any K shares work, K-1 fail, different subsets, 64-byte secret, tampering fails safely, decoy mode writes nothing.

## Phase J8: Encrypted file sharing 3.2 (25 min)
Direct chats, both online. 32 KiB chunks as `file-chunk` envelopes, max file 10 MB, allowed types png/jpg/gif/webp/pdf/java/py/txt, per-chunk metadata (fileId, sanitized fileName, seq, total, sha256), `JProgressBar`, reassembly with out-of-order/duplicate handling and a 60 s timeout, SHA-256 verification, save through `JFileChooser`. Tests: round trip, missing chunk never completes, hash mismatch rejected, bad names sanitized, size and type limits.

## Phase J9: Traffic padding 3.5 (20 min)
Fixed 8192-byte envelopes (room max 6 so wrapped keys fit; larger payloads split across frames) using `pad`; a `ScheduledExecutorService` sends encrypted `dummy` envelopes every few seconds when idle; receivers drop dummies after signature verification. Settings toggle and a dev panel showing frame sizes and timing. Tests: all padded frames the same size, dummies never displayed, splitting works.

## Phase J10: Whiteboard and code pad 4.2 (25 min)
Tabs per conversation. `JPanel` whiteboard with normalized 0..1 coordinates, color and width, Clear, batching at about 30 sends per second, validation and rate limiting of incoming strokes. Code pad: `JTextArea`, last-writer-wins with a version counter (document the limit). Both use the existing signed hybrid-encrypted envelopes of types `whiteboard` and `codepad`, never persisted. Tests: payload validation, batching, rate limit, LWW resolution.

## Phase J11: P2P LAN mode 4.3 (30 min)
`MulticastSocket` UDP discovery (group 230.0.0.1, port 45678) broadcasting signed hello announcements, then a direct TCP connection between peers running the same E2EE handshake without the server, with a "Direct P2P" badge. Manual "connect to IP" fallback because campus Wi-Fi often blocks multicast. Tests: announcement signing and parsing, direct handshake over loopback.

## Phase J12 (optional): Offline mailbox (25 min)
Server queue for offline direct-chat recipients (text, file-chunk, key-share only), limits 200 envelopes / 2 MiB per recipient and 100 per sender-recipient pair, 7-day expiry, delivery after a READY control, deletion only after ACK, client saves before acking and dedupes by signature. Document the metadata the server can see.

## Phase J13: Finish (20 min)
Final README (build, run, test), `docs/SECURITY.md` (what each feature protects against and its limits), `docs/DEMO.md` (step by step demo script), runnable jar (`jar` tool) with `run-server.bat` / `run-client.bat`, optional TLS through `SSLServerSocket` and a `keytool` self-signed certificate, full test pass, final notes in README listing what is built.

## Time estimate
Agent time about 5.5 to 7.5 hours for J0 to J13, plus testing and fixing: realistically 8 to 12 hours of focused work, spread over several days if needed. Do not start a phase you cannot finish and test. If a phase is not working after about 20 minutes: undo with `git restore .` and `git clean -fd`, and move on.
