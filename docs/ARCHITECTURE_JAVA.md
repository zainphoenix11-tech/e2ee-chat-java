# Java Architecture & Global Rules

This document summarizes the architectural constraints for the pure Java 17 E2EE Chat desktop application and maps each section of `docs/master_feature_specifications.md` (sections `2.1` to `4.3`) to its planned package, classes, and implementation phase.

---

## 1. Global Rules Summary

1. **JDK 17 Only (Zero External Dependencies):**
   - Target Java 17 (`javac --release 17`). No Maven, Gradle, or third-party JARs.
   - Crypto: `javax.crypto` / `java.security` only.
   - Networking: raw `java.net` sockets (`ServerSocket`, `Socket`, `MulticastSocket`).
   - UI: Swing (`javax.swing`, `java.awt`).
   - Serialization: binary `DataOutputStream` / `DataInputStream` (no JSON).
2. **Project Layout & Scripts:**
   - Source root: `src/com/e2ee/{common,crypto,server,client,client/ui,client/store,test}/`.
   - Build output: `out/` (ignored or regenerated on build).
   - Root PowerShell scripts: `build.ps1`, `test.ps1`, `run-server.ps1 [port]`, `run-client.ps1`.
   - Tests run via `com.e2ee.test.AllTests` using `com.e2ee.test.TestRunner` (no JUnit).
   - `reference-web/` is read-only behavior reference and is never modified or compiled.
3. **Binary Wire Protocol (Raw TCP, Default Port `9090`):**
   - Frame format: 4-byte big-endian payload length + payload, max payload **64 KiB** (65,536 bytes).
   - Payload type byte: `0x01` = `CONTROL`, `0x02` = `ENVELOPE`.
   - `ENVELOPE` fields in exact `DataOutputStream` order:
     1. `version` (`byte`, value `1`)
     2. `type` (UTF string)
     3. `roomId` (UTF string)
     4. `from` (UTF string)
     5. `ts` (`long`)
     6. `expiresAt` (`long`, `0` = none)
     7. `iv` (length-prefixed `byte[]`)
     8. `ct` (length-prefixed `byte[]`)
     9. `wrappedKeys` (`int` count, followed by pairs of `userId` UTF string + length-prefixed `byte[]`, sorted ascending by `userId`)
     10. `sig` (length-prefixed `byte[]`)
     11. `pad` (length-prefixed `byte[]`)
   - **Signature input:** exact deterministic bytes of fields 1–9 (`version` through `wrappedKeys`), excluding `sig` and `pad`.
   - `CONTROL` format: `op` (UTF string) + `int` count + string key/value pairs (binary values encoded as Base64 strings).
   - **Blind Relay Rule:** the server parses only `type`, `roomId`, and `from` from `ENVELOPE` frames and forwards the **original frame bytes unchanged**. It never reads `iv`, `ct`, `wrappedKeys`, or `sig`.
4. **Cryptographic Standards:**
   - Key wrapping: `RSA/ECB/OAEPPadding` (2048-bit RSA) with explicit `OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)`.
   - Payload encryption: `AES/GCM/NoPadding` (256-bit key, fresh random 12-byte IV per message, 128-bit authentication tag).
   - Signatures: ECDSA P-256 (`SHA256withECDSA`) on every envelope; verify signature **first** and drop invalid envelopes immediately.
   - Replay protection: bounded replay cache of the last 2,000 signatures.
   - Key fingerprints: SHA-256 over the sorted concatenation of both public keys of both peers.
   - Password KDF: `PBKDF2WithHmacSHA256`.
   - Randomness & comparison: `SecureRandom` only; constant-time equality via `MessageDigest.isEqual`.
5. **Concurrency Model:**
   - Server: `ServerSocket.accept()` loop + `ExecutorService` + one `ClientHandler` per connection; thread-safe collections for rooms and sessions.
   - Client: dedicated socket reader thread; all Swing state updates dispatched onto the EDT via `SwingUtilities.invokeLater`.
6. **Security Hygiene & Honest JVM Notes:**
   - Never log message plaintexts, passwords, login secrets, session tokens, or private keys.
   - Validate and size-limit all inputs; zero secret `byte[]` buffers after use where practical.
   - Document JVM realities honestly in comments: JVM cannot mark keys non-extractable, so private keys are stored encrypted on disk; base build uses raw TCP without TLS (optional TLS via `SSLServerSocket` is added in J13).
7. **UI & Code Style:**
   - Swing dark theme configured explicitly via `UIManager` colors; no emoji (fixed 6 color blocks + 6 words from a 64-word list for fingerprints).
   - Concise, why-oriented comments suitable for code walkthroughs.

---

## 2. Spec Section to Package & Class Mapping (Sections 2.1 – 4.3)

| Spec Section | Feature | Planned Package(s) | Planned Class(es) | Phase |
|---|---|---|---|---|
| **2.1** | Core Multi-Client Networking | `com.e2ee.common`, `com.e2ee.server`, `com.e2ee.client`, `com.e2ee.client.ui` | `FrameIO`, `Envelope`, `Control`, `ChatServer`, `ClientHandler`, `RoomRegistry`, `ChatClient`, `ClientApp`, `ConnectFrame`, `ChatFrame` | J1 |
| **2.2** | End-to-End Encryption (E2EE) Foundation | `com.e2ee.crypto`, `com.e2ee.client`, `com.e2ee.client.ui` | `Rsa`, `Aes`, `Signing`, `EnvelopeCrypto`, `Keybook`, `ReplayCache`, `ServerInspectorDialog` | J2 |
| **3.1** | Self-Destructing Messages (Ephemeral Chat) | `com.e2ee.client`, `com.e2ee.client.ui` | `EphemeralMessageManager` (using `javax.swing.Timer` & buffer zeroing), `ChatFrame` timer selector | J6 |
| **3.2** | Zero-Knowledge File & Code Sharing | `com.e2ee.common`, `com.e2ee.client`, `com.e2ee.client.ui` | `FileTransferProtocol` (metadata & name sanitization), `FileTransferManager`, `FileTransferPanel` | J8 |
| **3.3** | Key Verification & MITM Alerts | `com.e2ee.crypto`, `com.e2ee.client.ui` | `Fingerprint`, `VerifyPeerDialog`, `KeyChangeBanner` | J3 |
| **3.4** | Duress Password (Panic Wipe Mode) | `com.e2ee.client.store`, `com.e2ee.client.ui` | `LocalVault`, `DecoyData`, `LoginFrame` (dual PBKDF2 derivation & panic wipe) | J7 |
| **3.5** | Traffic Padding (Anti-Metadata Analysis) | `com.e2ee.common`, `com.e2ee.client`, `com.e2ee.client.ui` | `PaddingHelper` (8192-byte fixed frames & splitting), `DummyTrafficScheduler`, `TrafficMonitorPanel` | J9 |
| **3.6** | Split-Key Group Vault (Shamir's Secret Sharing) | `com.e2ee.crypto`, `com.e2ee.client.ui` | `ShamirSecretSharing` (`BigInteger` over $p = 2^{521}-1$), `GroupVaultDialog` | J7 |
| **4.1** | Built-in Code Snippet Formatting | `com.e2ee.client.ui` | `CodeDetector`, `SyntaxTokenizer` (Java/Python/JS), `CodeMessagePane` (`JTextPane`) | J6 |
| **4.2** | Encrypted Shared Whiteboard / Live Code Pad | `com.e2ee.client`, `com.e2ee.client.ui` | `WhiteboardCodec`, `WhiteboardPanel`, `CodePadCodec`, `CodePadPanel` | J10 |
| **4.3** | P2P Direct LAN Mode & Dead-Drop | `com.e2ee.client`, `com.e2ee.client.ui` | `LanDiscovery` (`MulticastSocket` 230.0.0.1:45678), `P2PPeerTransport`, `P2PConnectDialog` | J11 |

---

## 3. Supporting Infrastructure Phases

| Area | Purpose | Planned Package(s) | Planned Class(es) | Phase |
|---|---|---|---|---|
| **Skeleton & Harness** | Folder layout, build/test/run scripts, zero-dep test framework | `com.e2ee.test` | `TestRunner`, `AllTests` | J0 |
| **Accounts & Encrypted Vault** | Server auth/rate-limits/account store & PBKDF2-encrypted client vault | `com.e2ee.server`, `com.e2ee.client.store`, `com.e2ee.client.ui` | `AccountStore`, `AuthRateLimiter`, `LocalVault`, `AccountStorage`, `LoginFrame`, `RegisterFrame`, `NewDeviceDialog` | J4 |
| **Contacts & Direct Chats** | Encrypted contact book, directory lookup check, `dm:<a>:<b>` rooms | `com.e2ee.client`, `com.e2ee.client.store`, `com.e2ee.client.ui` | `ContactStore`, `SidebarPanel`, `AddContactDialog` | J5 |
| **Offline Mailbox (Optional)** | Bounded server-side encrypted envelope queue for offline DMs | `com.e2ee.server`, `com.e2ee.client` | `OfflineMailboxStore`, `MailboxSyncClient` | J12 |
| **Packaging & Optional TLS** | Runnable JARs, `.bat` launchers, `SSLServerSocket`, final security & demo docs | `com.e2ee.server`, `com.e2ee.client` | `TlsSocketFactory`, `ChatServer`, `ClientApp` | J13 |

---

## 4. Offline Mailbox (Phase J12): Metadata Visible to the Server

The offline mailbox (`OfflineMailboxStore` + `MailboxSyncClient`) queues direct-chat (`dm:<a>:<b>`) envelopes of types `text`, `file-chunk`, and `key-share` when the recipient is not present in the DM room, bounded at **200 envelopes / 2 MiB per recipient**, **100 envelopes per sender-recipient pair**, and **7-day TTL**. Items are delivered only after an authenticated `READY` control and deleted only after the recipient saves locally and sends `MAILBOX_ACK` (deduplicating re-deliveries by ECDSA signature).

To enforce routing, quotas, and TTL expiry while preserving the blind-relay rule, **the server can observe the following metadata** for queued items:
- **Social graph & endpoints:** sender username (`from`), recipient username (derived from `dm:<a>:<b>`), and `roomId`.
- **Envelope type:** whether each queued item is `text`, `file-chunk`, or `key-share` (`hello`, `dummy`, `whiteboard`, and `codepad` are never queued).
- **Timing & queue depth:** server-side `enqueuedAtMs`, `expiresAtMs` (7 days), delivery/ACK timestamps, and how many envelopes are pending per sender-recipient pair.
- **Size:** exact wire byte length of each queued frame (8,192 bytes when traffic padding is enabled, though chunk counts/frequency remain observable).

**What the server still cannot see:** message plaintexts, filenames or file contents, Shamir share payloads, `iv`, `ct`, `wrappedKeys`, `sig`, `pad`, or envelope-level self-destruct `expiresAt`.
