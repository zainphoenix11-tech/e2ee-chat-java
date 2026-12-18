# E2EE Chat (Pure Java 17 Desktop)

A zero-dependency Java 17 desktop end-to-end encrypted (E2EE) chat application built exclusively with the standard JDK (`java.net`, `javax.crypto`, `java.security`, `javax.net.ssl`, and Swing — no Maven/Gradle, no JSON, and no third-party libraries).

---

## Prerequisites

- **JDK 17 or newer** (`java`, `javac`, `jar`, and `keytool` on `PATH`). Verify with:
  ```powershell
  java -version
  ```
- **Windows PowerShell 5.1+** (for `.ps1` scripts) or Command Prompt (for `.bat` launchers).

---

## Build, Test, Package, and Run

Run all commands from the repository root (`c:\dev\e2ee-chat-java`).

### 1. Compile and Run Tests

```powershell
# Compile all Java sources to out/ (javac --release 17 -Xlint:all)
.\build.ps1

# Build and run the full test suite (com.e2ee.test.AllTests)
.\test.ps1
```

### 2. Run Directly from Compiled Classes (`out/`)

```powershell
# Terminal 1: Start the blind-relay server (default TCP port 9090, plain localhost)
.\run-server.ps1 9090

# Terminal 2 / 3 / 4: Start desktop clients (open 2 or 3 windows to test chat)
.\run-client.ps1
```

### 3. Package Runnable JARs (`jar` tool) and `.bat` Launchers

```powershell
# Build dist\e2ee-chat.jar (client) and dist\e2ee-server.jar (server)
.\build-jar.ps1
```

Launch using the Windows batch launchers (auto-builds the JARs if `dist\` does not exist yet):

```bat
REM Terminal 1: start server on default port 9090
run-server.bat 9090

REM Terminal 2 / 3: start client GUI
run-client.bat
```

Or run the JARs directly with `java -jar`:

```powershell
java -jar dist\e2ee-server.jar 9090
java -jar dist\e2ee-chat.jar
```

---

## Optional TLS (`SSLServerSocket` / `SSLSocket`)

Transport-layer TLS is **disabled by default** so plain `127.0.0.1:9090` works out of the box with zero certificate setup. Inner E2EE (RSA-2048 OAEP + AES-256-GCM + ECDSA P-256 + peer key pinning) is always active either way.

To enable TLS with a `keytool` self-signed certificate (keep generated keystores out of git; `certs/`, `*.p12`, and `*.cer` are gitignored):

```powershell
New-Item -ItemType Directory -Path certs -Force | Out-Null

# 1. Generate server PKCS12 keystore with self-signed RSA-2048 certificate
keytool -genkeypair -alias e2ee-server -keyalg RSA -keysize 2048 `
  -storetype PKCS12 -keystore certs\server.p12 -storepass changeit -keypass changeit `
  -dname "CN=localhost" -ext "SAN=dns:localhost,ip:127.0.0.1" -validity 365

# 2. Export public certificate and import into a client truststore
keytool -exportcert -alias e2ee-server -keystore certs\server.p12 -storepass changeit `
  -rfc -file certs\server.cer
keytool -importcert -noprompt -alias e2ee-server -file certs\server.cer `
  -keystore certs\truststore.p12 -storetype PKCS12 -storepass changeit
```

Start the server and clients with TLS enabled:

```powershell
# Server (with keystore)
.\run-server.bat 9090 --tls --keystore certs\server.p12 --keystore-pass changeit
# Or via PowerShell / JAR:
java -jar dist\e2ee-server.jar 9090 --tls --keystore certs\server.p12 --keystore-pass changeit

# Client (pinned to exported truststore; also pre-checks "Use TLS (SSL)" in LoginFrame)
.\run-client.bat --truststore certs\truststore.p12 --truststore-pass changeit
```

Alternatively, you can start the client normally with `.\run-client.bat` and check **"Use TLS (SSL) for server connection"** on the login/register screen (when no `-De2ee.tls.truststore` is set, the UI checkbox accepts self-signed dev certs while inner E2EE key pinning still verifies peer identity keys).

---

## Project Layout

```text
src/com/e2ee/
  common/       Binary framing (FrameIO), Envelope, Control, FileTransferProtocol,
                PaddingHelper, and optional TlsSocketFactory
  crypto/       RSA-2048 OAEP, AES-256-GCM, ECDSA P-256 Signing, EnvelopeCrypto,
                Fingerprint, Keybook, ReplayCache, ShamirSecretSharing, GroupVault
  server/       ChatServer, ClientHandler, RoomRegistry, AccountStore, SessionStore,
                AuthRateLimiter, OfflineMailboxStore
  client/       ChatClient, AuthClient, E2eeSession, EphemeralMessageManager,
                FileTransferManager, MailboxSyncClient, DummyTrafficScheduler,
                WhiteboardCodec, CodePadCodec, LanDiscovery, P2PPeerTransport
  client/store/ AuthCrypto, LocalVault, AccountStorage, ContactStore, DecoyData
  client/ui/    Dark-theme Swing UI (LoginFrame, RegisterFrame, ChatFrame, SidebarPanel,
                VerifyPeerDialog, KeyChangeBanner, ServerInspectorDialog, GroupVaultDialog,
                FileTransferPanel, TrafficMonitorPanel, WhiteboardPanel, CodePadPanel,
                P2PConnectDialog, SettingsDialog, CodeMessagePane, SyntaxTokenizer)
  test/         Built-in TestRunner and AllTests suite (PhaseJ1Tests..PhaseJ13Tests)
docs/
  ARCHITECTURE_JAVA.md
  SECURITY.md
  DEMO.md
  JAVA_REBIRTH_PLAN.md
  master_feature_specifications.md
```

---

## What Is Built (`J0`–`J13`)

- **J0 — Skeleton & Test Harness:** Pure JDK 17 package layout, PowerShell build/test/run scripts, `TestRunner` / `AllTests`.
- **J1 — Core Binary TCP Networking:** Length-prefixed binary frames (max 64 KiB), `CONTROL` (`0x01`) and `ENVELOPE` (`0x02`), blind-relay server forwarding original envelope bytes unchanged, room limits (group max 6, `dm:` max 2, max 40 rooms per connection), presence, and client auto-reconnect backoff (1, 2, 4, 8, 15 s).
- **J2 — E2EE Foundation:** RSA-2048 OAEP (SHA-256, MGF1 SHA-256) key wrapping, AES-256-GCM (fresh 12-byte IV, 128-bit tag), ECDSA P-256 (`SHA256withECDSA`) verified first on every envelope, bounded `ReplayCache` (2,000 signatures), signed `hello` handshake, and **"What Server Sees"** frame inspector.
- **J3 — Fingerprints & MITM Blocking:** Shared `Fingerprint` (4×4 hex, 6 color blocks, 6 words from a 64-word list), `VerifyPeerDialog`, verified badge, and automatic peer blocking + red `KeyChangeBanner` ("Accept new key" / "Keep old key") on key change.
- **J4 — Accounts & Encrypted Local Vault:** Server `AccountStore` (`server-data/accounts.bin`, PBKDF2-HMAC-SHA256 100k iterations over client's 310k-iteration blind `loginSecret`), 5 s `AUTH` timeout, spoofed `from` drop, single active connection per account (`"replaced"` error), rate limiting (5/5m per user+IP, 20/hr per user), and AES-256-GCM encrypted per-account storage under `%USERPROFILE%\.e2ee-chat\<username>\` (identity keys, last 1,000 messages/room, pinned peers, verified fingerprints, replay cache).
- **J5 — Contacts & Direct Chats:** Encrypted contact book (max 100), directory key check (`LOOKUP_KEYS`, untrusted if `hello` mismatches), auto-joined `dm:<a>:<b>` rooms, online dots, unread counts, and shared per-peer trust state across rooms.
- **J6 — Self-Destruct Messages & Code Snippets:** Off / 5s / 10s / 30s / 1m signed `expiresAt` timers, shared `javax.swing.Timer` sweep, `byte[]` zeroing on expiry/logout, never persisted; `CodeMessagePane` with line numbers, Copy button, and from-scratch Java/Python/JavaScript `SyntaxTokenizer`.
- **J7 — Duress Password & Shamir Group Vault:** Dual-PBKDF2 login evaluation, panic wipe of account directory + zero-network/zero-disk decoy session; Shamir's Secret Sharing over $GF(2^{521}-1)$ (`2 <= K <= N <= 6`) with single-recipient `key-share` delivery and unlock UI.
- **J8 — Encrypted File Sharing:** Direct-chat transfers (`32 KiB` chunks, max `10 MB`, allowlisted extensions `png/jpg/jpeg/gif/webp/pdf/java/py/txt`, filename sanitization, out-of-order/duplicate handling, 60 s timeout, SHA-256 verification, `JFileChooser` save).
- **J9 — Traffic Padding:** Fixed 8,192-byte envelopes (`PaddingHelper`), automatic fragmentation/reassembly for larger payloads, idle encrypted `dummy` traffic scheduler, Settings toggle, and `Traffic Monitor` panel.
- **J10 — Encrypted Whiteboard & Live Code Pad:** Per-conversation tabs (`Chat`, `Whiteboard`, `Code Pad`) using signed E2EE `whiteboard` (~30 Hz batching, normalized `[0..1]` coords, 2,000-stroke cap, per-sender rate limit) and `codepad` (LWW revision counter) envelopes, never persisted.
- **J11 — Direct P2P LAN Mode:** UDP multicast discovery (`230.0.0.1:45678`) with signed announcements, direct peer TCP `E2eeSession` handshake without the central server, `"Direct P2P"` badge, and manual `"Connect to IP"` fallback.
- **J12 — Offline Mailbox:** Bounded server queue for offline DMs (`text`, `file-chunk`, `key-share` only; 200 envelopes / 2 MiB per recipient, 100 per sender-recipient pair, 7-day expiry), `READY`-gated delivery, save-before-`MAILBOX_ACK`, and signature deduplication.
- **J13 — Packaging, Optional TLS, & Final Docs:** `build-jar.ps1`, `run-server.bat`, `run-client.bat`, optional `SSLServerSocket` / `SSLSocket` via `TlsSocketFactory`, `docs/SECURITY.md`, and `docs/DEMO.md`.

---

## Known Limits

- **JVM key extractability:** Standard JVM memory cannot mark `PrivateKey` or `SecretKey` objects as non-extractable (unlike browser Web Crypto); keys are protected at rest in AES-256-GCM files but exist in heap memory while unlocked.
- **TLS is optional (off by default):** Without `--tls` / `-De2ee.tls.enabled=true`, the server socket uses plain TCP (while inner E2EE still encrypts and signs envelope payloads).
- **Offline mailbox & relay metadata:** The server sees sender/recipient usernames, `roomId`, envelope `type`, timestamps, queue depth, and frame sizes (see [docs/SECURITY.md](docs/SECURITY.md)).
- **Self-destruct limits:** Mutable `byte[]` buffers are zeroed on expiry, but Java `String` / Swing UI copies await GC and OS screenshots/cameras cannot be blocked.
- **Code Pad concurrency:** Uses simple last-writer-wins (LWW) with a monotonic revision counter rather than CRDT/OT; simultaneous edits may overwrite each other.
- **LAN multicast:** Campus/corporate Wi-Fi often drops UDP multicast (`230.0.0.1:45678`); use **"Connect to IP"** in the **LAN / P2P** dialog when discovery is blocked.
- **P2P LAN transport:** Direct peer TCP connections use the E2EE `hello` + hybrid-encrypted envelope protocol without TLS.
