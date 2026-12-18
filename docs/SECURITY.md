# Security Model & Honest Threat Analysis

This document explains what each security feature in **E2EE Chat (Java 17)** protects against, the cryptographic mechanisms used, and the **honest limitations** of the implementation and the JVM runtime.

---

## 1. End-to-End Encryption & Blind Relay (`J1`, `J2`)

**Implementation:** `Rsa`, `Aes`, `Signing`, `EnvelopeCrypto`, `ReplayCache`, `ChatServer`, `ClientHandler`

### What It Protects Against
- **Server / passive relay eavesdropping:** Message plaintexts, file bytes, whiteboard strokes, code pad text, and Shamir shares are encrypted with a fresh per-message 256-bit AES-GCM key (`AES/GCM/NoPadding`, random 12-byte IV, 128-bit tag). That AES key is wrapped separately for each recipient using `RSA/ECB/OAEPPadding` (2048-bit RSA, SHA-256, MGF1 SHA-256). The server parses only `type`, `roomId`, and `from` and forwards the exact frame bytes unchanged.
- **Tampering & key-wrapping manipulation:** Every envelope is signed with ECDSA P-256 (`SHA256withECDSA`) over `version`, `type`, `roomId`, `from`, `ts`, `expiresAt`, `iv`, `ct`, and `wrappedKeys` (sorted by `userId`). Receivers verify the signature **before** decrypting or trusting any field and drop invalid frames immediately.
- **Replay attacks:** Receivers check incoming signatures against a bounded `ReplayCache` (last **2,000** signatures) persisted per account.
- **Sender spoofing:** In authenticated mode, the server drops any envelope whose `from` does not match the authenticated session username; clients also drop envelopes whose `from` does not match a pinned sender's ECDSA key.

### Honest Limits
- **No forward secrecy (no Double Ratchet):** Messages use static RSA-2048 identity keys to wrap per-message AES keys. If a user's long-term RSA private key is later extracted from a compromised device and old ciphertext frames were captured, past traffic could be decrypted (except ephemeral/padded traffic not saved).
- **JVM key extractability:** Unlike Web Crypto (`extractable: false`), a standard JVM cannot mark `PrivateKey` or `SecretKey` objects as non-extractable. While a session is unlocked, key material resides in JVM heap memory and is accessible to a local debugger, memory dump, or OS-level malware running as the same user.
- **Replay cache window:** `ReplayCache` bounds memory/storage to the most recent 2,000 signatures; messages older than 2,000 envelopes could theoretically be replayed if not otherwise bounded by room/session context.

---

## 2. Optional Transport TLS (`J13`)

**Implementation:** `TlsSocketFactory`, `ChatServer`, `AuthClient`, `ChatClient`

### What It Protects Against
- **Plaintext control metadata on the wire:** When enabled (`--tls` on the server and truststore/TLS on the client), `SSLServerSocket` and `SSLSocket` wrap the TCP stream in TLS 1.3 / TLS 1.2, encrypting `LOGIN` / `REGISTER` `loginSecret` frames, session tokens, `JOIN`/`LEAVE` room names, `PRESENCE`, `LOOKUP_KEYS`, and `MAILBOX_ACK` controls against passive network sniffers.

### Honest Limits
- **Disabled by default in the base build:** Plain localhost (`127.0.0.1:9090`) runs over raw TCP with no TLS so students/presenters can run locally without certificates. Without TLS, an on-path observer sees `CONTROL` frames (`username`, `roomId`, `loginSecret` PBKDF2 output, session `token`) even though `ENVELOPE` ciphertexts remain E2EE.
- **Self-signed dev mode vs. pinned truststore:** Checking **"Use TLS (SSL)"** in the UI without `-De2ee.tls.truststore=...` uses `trustSelfSigned()`, which skips X.509 CA chain validation for convenience; an active network attacker could terminate TLS, though inner E2EE + key pinning still prevents reading messages or forging peer identities. Using an explicit truststore (`--truststore certs\truststore.p12`) pins the server certificate.
- **P2P LAN mode:** Direct peer TCP connections (`P2PPeerTransport`) run E2EE over raw TCP without TLS because peers do not hold CA/server certificates.

---

## 3. Key Verification & MITM Detection (`J3`, `J5`)

**Implementation:** `Fingerprint`, `Keybook`, `VerifyPeerDialog`, `KeyChangeBanner`

### What It Protects Against
- **Malicious server / directory substitution (MITM):** When adding a contact via `LOOKUP_KEYS`, server-returned keys are **not** blindly trusted. When a peer's signed `hello` arrives, if it differs from either the directory key or a previously pinned key in `Keybook`, the peer is marked **BLOCKED** across all rooms: nothing is encrypted for them, and all incoming envelopes from them are dropped until the user explicitly chooses **Accept new key** or **Keep old key**.
- **Out-of-band verification:** Both peers compute an identical `Fingerprint` (SHA-256 over the sorted concatenation of both users' RSA + ECDSA SPKI public keys), rendered as 4×4 hex groups, 6 color blocks, and 6 words from a 64-word list.

### Honest Limits
- **Trust On First Use (TOFU) before verification:** Until two users compare fingerprints out-of-band and click **Mark as verified**, a compromised server could perform a MITM attack on the *very first* connection before any key was pinned.

---

## 4. Accounts, Auth Rate Limiting, & Encrypted Local Vault (`J4`)

**Implementation:** `AuthCrypto`, `AccountStore`, `AuthRateLimiter`, `SessionStore`, `LocalVault`, `AccountStorage`

### What It Protects Against
- **Server seeing the user's password:** The client computes `loginSecret = PBKDF2WithHmacSHA256(password, "e2ee-auth:" + lowercase(username), 310000)` locally. The plaintext password never leaves the client. The server hashes `loginSecret` again with a random 16-byte salt (100,000 PBKDF2 iterations) before storing in `server-data/accounts.bin`.
- **Username enumeration & timing leaks:** Unknown usernames execute a dummy PBKDF2 verification and return the exact same error as a wrong password.
- **Brute-force login guessing:** `AuthRateLimiter` locks after **5 failed logins per (username, IP) for 5 minutes** and caps at **20 failed logins per username per hour**.
- **Unauthenticated / spoofed sockets:** Connections must complete `AUTH` within **5 seconds**. One active connection is allowed per account (new logins send `"replaced"` and close the older socket).
- **Plaintext disk theft on the client:** `%USERPROFILE%\.e2ee-chat\<username>\` stores private keys, contacts, pinned peers, verified fingerprints, replay cache, and the last 1,000 messages per room encrypted with AES-256-GCM under a separate vault key (`PBKDF2("vault" || 16-byte random salt, 310k)`), using GCM AAD (`recordName`) to prevent cross-file ciphertext swapping.

### Honest Limits
- **Single-password domain separation:** Both `loginSecret` and the local vault key derive from the user's single account password. A weak password remains vulnerable to offline dictionary attacks if an attacker steals the local vault files or `server-data/accounts.bin`.
- **In-memory rate-limit state:** `AuthRateLimiter` resets if the server process restarts.

---

## 5. Self-Destruct Messages (`J6`)

**Implementation:** `EphemeralMessageManager`, `CodeMessagePane`, `ChatFrame`

### What It Protects Against
- **Casual post-expiry recovery from chat history:** Ephemeral messages carry `expiresAt` inside the ECDSA signature, are **never** persisted to `AccountStorage`, are dropped immediately if already expired on arrival, and are swept by a shared 250 ms `javax.swing.Timer`. Active bodies are stored in mutable `byte[]` buffers and overwritten with zeros on expiry or logout.

### Honest Limits
- **JVM `String` / Swing GC lag:** Rendering text into Swing (`JTextPane` / `Document`) creates immutable `java.lang.String` objects in JVM heap memory. Zeroing `EphemeralEntry`'s `byte[]` removes the authoritative buffer, but transient Swing/String copies remain in RAM until garbage collection and heap reuse.
- **Physical / OS capture:** Nothing in software can prevent a malicious recipient from taking an OS screenshot, recording the screen, photographing the monitor, or copying text before the timer expires.

---

## 6. Duress Password & Decoy Mode (`J7`)

**Implementation:** `AuthCrypto`, `LocalVault`, `DecoyData`, `LoginFrame`

### What It Protects Against
- **Coerced unlock of local vault:** An optional duress password is stored only as a salted PBKDF2-HMAC-SHA256 hash (`duress.dat`). On every login, **both** PBKDF2 derivations run (using a fixed dummy salt if no duress password is set) to prevent timing leakage. Matching the duress password deletes `%USERPROFILE%\.e2ee-chat\<username>\` and opens an offline, zero-network, zero-write decoy chat with realistic fake contacts and messages.

### Honest Limits
- **SSD wear-leveling & OS forensic artifacts:** `Files.deleteIfExists` removes directory entries, which defeats casual inspection, but modern SSD controllers, OS swap/pagefile, or Volume Shadow Copies may retain old ciphertext blocks on disk.
- **Server account remains intact:** Duress mode performs zero network calls by design (to avoid alerting an observer via traffic or touching the server), so the server-side account record and any queued offline mailbox frames remain on the server.
- **Static decoy plausibility:** An adversary with deep knowledge of the user's real conversations may recognize static decoy history.

---

## 7. Shamir Split-Key Group Vault (`J7`)

**Implementation:** `ShamirSecretSharing`, `GroupVault`, `GroupVaultDialog`

### What It Protects Against
- **Single-point secret compromise:** Encrypts secret text with a random 256-bit AES-GCM key and splits that key over $GF(2^{521}-1)$ (`BigInteger`, `2 <= K <= N <= 6`). Any $K-1$ shares reveal information-theoretically zero bits of the key; shares are delivered individually via `key-share` envelopes wrapped for **one recipient only**.

### Honest Limits
- **Share transport & storage:** Shares delivered in-band depend on E2EE transport and the recipient's local vault security. If $K$ recipients collude (or $K$ devices are compromised), the secret can be reconstructed.

---

## 8. Encrypted File Sharing (`J8`)

**Implementation:** `FileTransferProtocol`, `FileTransferManager`, `FileTransferPanel`

### What It Protects Against
- **Relay inspection & file tampering:** Files (max **10 MB**) are split into **32 KiB** binary `file-chunk` envelopes encrypted and signed per chunk. Receivers verify the full-file **SHA-256** digest after reassembly, discard incomplete transfers after a **60 s** timeout, enforce an extension allowlist (`png`, `jpg`, `jpeg`, `gif`, `webp`, `pdf`, `java`, `py`, `txt`), and strip path traversal (`../`, `\`), control/bidi characters, and Windows-illegal characters from filenames.

### Honest Limits
- **Payload size & timing visibility:** Even with chunking, the total number of chunks reveals approximate file size unless padded/fragmented with dummy traffic.
- **Decrypted file on disk:** Once the user saves a received file via `JFileChooser`, it is stored unencrypted on the OS filesystem.

---

## 9. Traffic Padding (`J9`)

**Implementation:** `PaddingHelper`, `DummyTrafficScheduler`, `TrafficMonitorPanel`

### What It Protects Against
- **Message length fingerprinting:** When enabled, every outgoing envelope is padded with `SecureRandom` bytes in `pad` (excluded from ECDSA signature input) to an exact **8,192-byte** payload, and larger messages are automatically split across multiple 8,192-byte fragments (room size capped at 6 so wrapped keys fit). Idle `dummy` envelopes are sent periodically and dropped after signature verification.

### Honest Limits
- **Long-term volume & correlation analysis:** Fixed 8,192-byte frames hide single-message lengths, but multi-frame bursts (e.g., large file transfers) and long-term session activity remain observable by a global passive adversary.

---

## 10. Collaborative Whiteboard & Code Pad (`J10`)

**Implementation:** `WhiteboardCodec`, `WhiteboardPanel`, `CodePadCodec`, `CodePadPanel`

### What It Protects Against
- **Eavesdropping & stroke flooding:** All `whiteboard` and `codepad` payloads use the same signed E2EE envelopes, are never persisted to disk, validate coordinates/colors/lengths, and enforce a per-sender sliding-window rate limit on incoming whiteboard strokes.

### Honest Limits
- **Code Pad conflict resolution:** Uses a simple last-writer-wins (LWW) revision counter (`rev` + lexicographic sender tie-break); simultaneous edits by two peers can overwrite each other.

---

## 11. Direct P2P LAN Mode (`J11`)

**Implementation:** `LanDiscovery`, `P2PPeerTransport`, `P2PConnectDialog`

### What It Protects Against
- **Central server outage or untrusted relay:** Discovers LAN peers via signed UDP multicast announcements (`230.0.0.1:45678`) or manual IP:port entry and establishes direct peer TCP connections running the exact same `E2eeSession` signed `hello` + hybrid-encrypted envelope protocol.

### Honest Limits
- **LAN broadcast visibility & multicast blocking:** Multicast announcements expose the sender's username, public keys, and listening TCP port on the local subnet, and many campus/corporate Wi-Fi networks drop UDP multicast (requiring manual IP:port entry).

---

## 12. Offline Mailbox (`J12`)

**Implementation:** `OfflineMailboxStore`, `MailboxSyncClient`

### What It Protects Against
- **Lost direct messages when recipient is offline:** Queues encrypted `text`, `file-chunk`, and `key-share` DM frames up to **200 envelopes / 2 MiB per recipient**, **100 envelopes per sender-recipient pair**, and **7-day TTL**. Envelopes are delivered only after authenticated `READY` and deleted only after the client persists locally and sends `MAILBOX_ACK` (deduplicated by ECDSA signature).

### Server-Visible Metadata (Honest Disclosure)
To enforce routing, quotas, and TTL expiry while preserving the blind-relay rule, the server **can observe**:
1. **Social graph & endpoints:** Sender username (`from`), recipient username, and `dm:<a>:<b>` `roomId`.
2. **Envelope type:** Whether a queued item is `text`, `file-chunk`, or `key-share` (`hello`, `dummy`, `whiteboard`, and `codepad` are never queued).
3. **Timing & queue depth:** `enqueuedAtMs`, `expiresAtMs`, delivery/ACK timestamps, and per-pair pending counts.
4. **Byte size:** Exact wire length of each queued frame (8,192 bytes when padding is enabled, though chunk counts remain visible).

The server **cannot** read message plaintexts, filenames or file contents, Shamir shares, `iv`, `ct`, `wrappedKeys`, `sig`, `pad`, or self-destruct `expiresAt`.
