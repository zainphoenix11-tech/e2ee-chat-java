# Architecture Specification: Web E2EE Chat Application
> **Implementation status:** this document describes the full design. Traffic padding (3.5), WebRTC P2P mode and dead-drop (4.3), and the offline mailbox (A5) are designed but NOT implemented in the submitted version. See README.md for the list of implemented features.


> **Status:** Architecture & Design Baseline (No feature code implemented yet)  
> **Source Specification:** [master_feature_specifications.md](./master_feature_specifications.md)  
> **Target Stack:** Vite + React + TypeScript (`/client`, Browser Web Crypto API only) · Node.js + TypeScript + `ws` (`/server`, dev: `tsx watch src/index.ts`, built-in `node:sqlite` / JSON fallback & `node:crypto` `scrypt` on server only)

---

## 1. Purpose & Platform Translation

This project converts the desktop Java E2EE chat specification into a modern web application while preserving its **zero-trust security model** and **pedagogical clarity** for student presentations.

| Java Desktop Concept | Web Equivalent | Notes |
| --- | --- | --- |
| `java.net.ServerSocket` + `ExecutorService` | Node.js + TypeScript + `ws` (`WebSocketServer`, dev: `tsx watch src/index.ts`) | Event-driven blind relay forwarding opaque JSON frames by `roomId` |
| `javax.crypto` & `java.security` | Browser **Web Crypto API** (`crypto.subtle`) | Zero third-party crypto packages; 100% native browser primitives |
| Swing / JavaFX UI | React + TypeScript + Vite | Componentized rooms, chat timeline, whiteboard canvas, code pad, vault UI |
| `javax.swing.Timer` | Browser `setTimeout` / `setInterval` + React state cleanup | Ephemeral self-destruct timers & traffic padding scheduler |
| `BigInteger` finite-field Shamir math | Native JS `BigInt` over the prime field $GF(2^{521} - 1)$ | Implemented from scratch in `client/src/crypto/` |
| `MulticastSocket` UDP LAN discovery | WebRTC `RTCPeerConnection` DataChannel + Optional Offline Encrypted Dead-Drop | Browsers cannot send raw UDP multicast; WebRTC + portable `.e2ee.json` signed bundles provide off-server P2P & optional dead-drop |

---

## 2. Fixed Architectural Decisions

### 2.1 Blind Relay Server (`/server`)
- The server is written in **TypeScript** (run in development with `tsx watch src/index.ts`, tested with **Vitest**) and acts as a **strict blind relay**.
- It parses **only** routing and authentication metadata (`v`, `type`, `roomId`, `from`, plus account, session, directory, and offline-delivery control/API metadata) needed to authenticate sockets and forward frames to connected or offline peers.
- It **never** persists readable content, never generates or holds private or symmetric keys, and never stores decrypted message history—persisting only account records and short-lived undelivered ciphertext envelopes (see [Section 7.7](#77-offline-delivery-mailbox-a5)).
- Active room membership is ephemeral in-memory state (`Map<roomId, Set<ClientConnection>>`): group rooms are capped at a **maximum of 6 members per room** (the relay rejects the 7th join), while 1:1 direct-chat rooms are restricted to their two named participants. Once accounts and sessions are active (Phase A2), WebSocket connections are token-authenticated and the relay rejects any frame whose `from` is not the authenticated username of that socket or whose `roomId` targets a direct chat that the user is not part of.

### 2.2 Client Startup, Asymmetric Keys & Key Storage
- At account registration on a device (or after login on a new device), each client generates two non-extractable (`extractable: false`) asymmetric key pairs via `crypto.subtle.generateKey`:
  - **RSA-OAEP 2048-bit (SHA-256)** for encryption / key wrapping:
    - Algorithm: `RSA-OAEP`, `modulusLength: 2048`, `publicExponent: new Uint8Array([1, 0, 1])`, `hash: "SHA-256"`.
    - Key usages: `encrypt` / `wrapKey` (public key), `decrypt` / `unwrapKey` (private key).
  - **ECDSA P-256 (SHA-256)** for sender authentication:
    - Algorithm: `ECDSA`, `namedCurve: "P-256"`, `hash: "SHA-256"`.
    - Key usages: `verify` (public key), `sign` (private key).
- Both public keys are exported as SPKI (`spki` → Base64), registered with the user's server account (discoverable via directory lookup), and announced to room peers in `ct` via a signed `"hello"` envelope routed through the blind relay.
- Both private keys are generated **once** at registration on the device and stay **non-extractable `CryptoKey` objects stored directly in IndexedDB** via structured cloning (never exported as raw key material). If a user logs in on a new device, that device generates new key pairs after login and replaces the account's registered public keys; contacts then see the Feature 3.3 key-change warning and must accept it (see [Section 7.4](#74-persistent-device-identity-keys--multi-device-key-rotation)).
- Chat history and contact data are encrypted at rest in IndexedDB with **AES-GCM** under a password-derived **vault key** (separate from the login secret; unlocked at login and locked at logout). Self-destructing messages (Feature 3.1) are never written to storage. Triggering a duress wipe (Feature 3.4) deletes only local device data (IndexedDB and browser storage) and does not delete the server account.

### 2.3 Hybrid Encryption (1:1 and Group Rooms)
Every encrypted message uses **per-message hybrid encryption**, supporting both 1:1 chats and multi-user rooms uniformly:

1. **Generate** a fresh random **AES-256-GCM** symmetric key (`256-bit`) and a fresh random **96-bit (`12-byte`) IV** (`crypto.getRandomValues`).
2. **Encrypt** the serialized JSON payload (plus optional uniform padding) with the AES-256-GCM key and IV, producing ciphertext `ct` (Base64).
3. **Wrap** the raw AES key individually for **each recipient** in the room (and optionally the sender if local re-decryption is desired) using that peer's RSA-OAEP public key (`crypto.subtle.wrapKey` or `encrypt` on raw key bytes). For `"key-share"`, `wrappedKeys` contains **only the single intended recipient**, never the whole room.
4. **Assemble & Sign** the `wrappedKeys` map (`{ [userId]: base64WrappedAesKey }`), sign the canonical envelope fields with the sender's ECDSA P-256 private key (`sig`), apply optional fixed-size padding (`pad`), and transmit the unified JSON envelope.
5. **Verify & Decrypt** on the receiver: verify `sig` against the sender's known ECDSA P-256 public key (**drop** any envelope with a missing or invalid signature), look up `wrappedKeys[myUserId]`, unwrap the AES-256-GCM key with the local RSA private key, then decrypt `ct` using `iv`.

```mermaid
flowchart LR
    P["Plaintext Payload JSON"] -->|"AES-256-GCM + 96-bit IV"| CT["ct (Base64 Ciphertext)"]
    AES["Random AES-256 Key"] -->|"Encrypt Payload"| CT
    AES -->|"RSA-OAEP Wrap (Peer A PubKey)"| WA["wrappedKeys[userA]"]
    AES -->|"RSA-OAEP Wrap (Peer B PubKey)"| WB["wrappedKeys[userB]"]
    CT --> ENV["Unified Wire Envelope"]
    WA --> ENV
    WB --> ENV
```

### 2.4 Unified Wire Envelope Schema
All WebSocket traffic between clients and the blind relay uses **one single JSON envelope format**:

```ts
export type EnvelopeType =
  | "text"
  | "file-chunk"
  | "dummy"
  | "whiteboard"
  | "codepad"
  | "key-share"
  | "hello";

export interface WireEnvelope {
  v: 1;                                 // Protocol version (always 1)
  type: EnvelopeType;                   // Discriminator for client handling
  roomId: string;                       // Target room identifier (used by relay)
  from: string;                         // Sender userId
  ts: number;                           // Sender Unix epoch ms timestamp
  expiresAt?: number;                   // Optional self-destruct Unix epoch ms
  iv: string;                           // Base64 12-byte AES-GCM IV (empty "" for unencrypted hello)
  ct: string;                           // Base64 ciphertext (or Base64 SPKI/metadata for hello)
  wrappedKeys: Record<string, string>;  // { [userId]: base64(RSA-OAEP(aesKey)) }
  sig: string;                          // Base64 ECDSA P-256 (SHA-256) signature over canonical fields
  pad?: string;                         // Optional Base64 padding string for fixed-size frames
}
```

- **Canonical Signature (`sig`):** Computed with ECDSA P-256 (SHA-256) over the deterministic UTF-8 JSON serialization of `[v, type, roomId, from, ts, expiresAt ?? null, iv, ct, sortedWrappedKeysEntries]`, where `sortedWrappedKeysEntries` is `Object.entries(wrappedKeys)` sorted lexicographically by recipient `userId`. `pad` is excluded from the signature so traffic padding can be applied without invalidating `sig`.
- **Signature Verification Rule:** Receivers verify `sig` against the sender's known ECDSA P-256 public key and **DROP any envelope with a missing or invalid signature**. (For an initial `"hello"`, the sender's ECDSA SPKI public key is read from `ct` to verify the self-signature and pinned; any subsequent key mismatch triggers a MITM alert.)

#### Envelope Type Semantics
| `type` | Encrypted? | Payload Inside `ct` | Purpose |
| --- | --- | --- | --- |
| `"hello"` | Public announcement | `{ displayName, rsaPublicKeySpki, ecdsaPublicKeySpki }` (or public keys + optional join/leave notice) | Announces a client's RSA-OAEP and ECDSA P-256 SPKI public keys to peers in `roomId`; `wrappedKeys` is `{}` and the envelope is signed (`sig`) |
| `"text"` | Yes (AES-GCM + RSA-OAEP) | `{ text, replyTo?, codeLanguage? }` | Standard or self-destructing (`expiresAt`) chat messages and auto-detected code snippets |
| `"file-chunk"` | Yes (AES-GCM + RSA-OAEP) | `{ fileId, fileName, mimeType, seq, total, dataBase64 }` | Zero-knowledge chunked binary/file transfer |
| `"dummy"` | Yes (AES-GCM + RSA-OAEP) | `{ noise: string }` (random bytes padded to uniform size) | Constant-rate cover traffic silently dropped after verification/decryption |
| `"whiteboard"` | Yes (AES-GCM + RSA-OAEP) | `{ op: "stroke" \| "clear", points, color, width }` | Real-time encrypted canvas drawing operations |
| `"codepad"` | Yes (AES-GCM + RSA-OAEP) | `{ rev, content, cursor?, language }` | Real-time collaborative encrypted code editor updates |
| `"key-share"` | Yes (AES-GCM + RSA-OAEP) | `{ vaultId, shareIndex, threshold, total, shareHex, fileMeta? }` | Shamir's Secret Sharing vault shares; `wrappedKeys` contains **only the single intended recipient**, never the whole room |

> **Why keep `"hello"` in the same envelope?**  
> Using a single `WireEnvelope` schema simplifies server validation (one parser/validator on the relay) and keeps the protocol clean and easy to explain during student presentations. For `"hello"`, `iv` is `""`, `wrappedKeys` is `{}`, `ct` holds the Base64-encoded UTF-8 JSON containing both the RSA-OAEP and ECDSA P-256 SPKI public keys, and `sig` authenticates the announcement.

#### 2.4.1 Why RSA-OAEP Alone Does Not Authenticate the Sender
RSA-OAEP encrypts and wraps keys using the **recipient's** public key, which is public knowledge available to the blind relay and every member in the room. Because anyone who holds a recipient's RSA-OAEP public key can encrypt an arbitrary payload and set any `from` identifier on the wire envelope, RSA-OAEP provides confidentiality to the recipient—not origin authentication or metadata integrity. Signing the canonical envelope fields with the sender's non-extractable **ECDSA P-256** private key proves the envelope originated from the holder of that signing key and prevents `from` spoofing or ciphertext swapping.

#### 2.4.2 Room Size Cap & Fixed-Size Traffic Padding Frames
- **Maximum 6 Members per Room:** The relay rejects a 7th join attempt. Fixed-size frames (feature 3.5) require a strict member cap because `wrappedKeys` grows by about **344 Base64 characters** (a 256-byte RSA-2048 ciphertext) per recipient—roughly 370–400 bytes per entry including `userId` and JSON syntax, or ~2.2–2.4 KiB for 6 recipients.
- **Fixed Frame Size (`8,192` bytes):** All padded wire envelopes are normalized via `pad` to an exact serialized UTF-8 length of **8,192 bytes** (8 KiB). This comfortably fits up to 6 recipients in `wrappedKeys`, `sig` (88 Base64 chars), and envelope metadata while leaving ~3.9 KiB of raw payload capacity per frame.
- **Splitting Large Payloads:** `file-chunk` payloads must be sized to fit the remaining payload capacity of a frame (about 2 KB of raw file data per chunk), so large files are split across many frames. Oversized `"text"`, `"whiteboard"`, or `"codepad"` payloads that exceed the remaining single-frame capacity are likewise split across sequential fixed-size frames.

#### 2.4.3 Server Control Frames (Relay → Client)
In addition to forwarding peer `WireEnvelope` frames verbatim, the blind relay emits lightweight JSON control frames using a `"control"` discriminator (never `"v"`/`"type"`) so clients can distinguish relay state notifications from peer-to-peer messages:
- **Presence Update:** `{"control": "presence", "roomId": "<roomId>", "users": ["alice", "bob"]}` — sent to every member of `roomId` whenever a socket joins or leaves the room.
- **Room Capacity Error:** `{"control": "error", "reason": "room-full"}` — sent to a connecting socket when the target room already has 6 members, immediately before the relay closes that socket.

### 2.5 Modular Crypto Architecture (`client/src/crypto/`)
- **All** cryptographic operations live strictly inside `client/src/crypto/`.
- UI components and network hooks **never** call `crypto.subtle` directly; they call clean, well-typed functions exported from `client/src/crypto/`.
- Every module is small, single-purpose, heavily commented for student walkthroughs, and backed by automated unit tests (`*.test.ts` running with Vitest).
- **Zero third-party crypto dependencies**: no `crypto-js`, `tweetnacl`, `node-forge`, `openpgp`, or `jose`. On the **client**, only standard Web Crypto API (`globalThis.crypto.subtle` and `globalThis.crypto.getRandomValues`) and native `BigInt` / `TextEncoder` / `TextDecoder` are allowed. (On the **server** only, Node's built-in `node:crypto` `scrypt` is allowed for hashing the client's login secret.)

### 2.6 Clear, Presentable Code Comments
- Every crypto module, protocol handler, and server relay function will include concise **why-oriented** docstrings and inline comments explaining the cryptographic steps (e.g., why a 96-bit IV must never be reused with the same AES-GCM key, why OAEP padding prevents chosen-ciphertext attacks, and how Shamir interpolation works).

---

## 3. Protocol Sequence: Join, Key Exchange, Chat, and MITM Check

```mermaid
sequenceDiagram
    participant Alice as Client A (Browser)
    participant Relay as Blind Relay (/server)
    participant Bob as Client B (Browser)

    Note over Alice: Generate non-extractable RSA-OAEP 2048<br/>+ ECDSA P-256 key pairs (stored in IndexedDB)
    Note over Bob: Generate non-extractable RSA-OAEP 2048<br/>+ ECDSA P-256 key pairs (stored in IndexedDB)

    Alice->>Relay: { v:1, type:"hello", roomId, from:"alice", ct:b64({rsaA, ecdsaA}), sig }
    Relay->>Bob: Forward "hello" envelope (verify sig)
    Bob->>Relay: { v:1, type:"hello", roomId, from:"bob", ct:b64({rsaB, ecdsaB}), sig }
    Relay->>Alice: Forward "hello" envelope (verify sig)

    Note over Alice,Bob: Both compute SHA-256 over sorted concatenation<br/>of both public keys of each peer
    Note over Alice,Bob: Trigger MITM alert if a peer's public key changes mid-session

    Note over Alice: Generate AES-256-GCM key + 12B IV<br/>Encrypt payload -> ct<br/>Wrap AES key with rsaB -> wrappedKeys["bob"]<br/>Sign canonical fields with ECDSA -> sig
    Alice->>Relay: { v:1, type:"text", roomId, from:"alice", iv, ct, wrappedKeys, sig }
    Relay-->>Relay: Relay sees opaque ct & wrappedKeys only
    Relay->>Bob: Forward "text" envelope
    Note over Bob: Verify sig (drop if missing/invalid)<br/>Unwrap AES key with privRSA_B<br/>Decrypt ct with AES-GCM + iv
```

---

## 4. Feature Mapping from Master Specification

| Spec ID | Feature | Where Implemented | Key Mechanism |
| --- | --- | --- | --- |
| **2.1** | Multi-client networking | `server/src/` + `client/src/net/` | `ws` room router + browser `WebSocket` client with reconnect |
| **2.2** | E2EE Foundation | `client/src/crypto/rsa.ts`, `aes.ts`, `signing.ts`, `envelope.ts` | RSA-OAEP 2048 + AES-256-GCM hybrid encryption + ECDSA P-256 (`sig`) sender authentication |
| **3.1** | Self-destructing messages | `client/src/features/ephemeral/` | `expiresAt` timestamp + client countdown & memory/state wipe |
| **3.2** | Zero-knowledge file sharing | `client/src/features/files/` | Chunk slicing (~2 KB raw data/chunk), per-chunk `"file-chunk"` envelope, local reassembly & Blob download |
| **3.3** | Key verification & MITM alerts | `client/src/crypto/fingerprint.ts` | `SHA-256` over sorted concatenation of both public keys (RSA-OAEP + ECDSA P-256) of each peer → hex + color/emoji fingerprint + key-change detector |
| **3.4** | Duress password (panic wipe) | `client/src/crypto/duress.ts` + `features/auth/` | Builds on the PBKDF2-SHA-256 AES-GCM local vault (encrypting chat history and contacts at rest); duress match wipes only local device data (IndexedDB & browser storage, not the server account) and loads decoy room |
| **3.5** | Traffic padding | `client/src/crypto/padding.ts` + `net/trafficPadder.ts` | Fixed **8,192-byte** frame padding (`pad`, max 6 room members) + interval `"dummy"` frames dropped silently by receivers |
| **3.6** | Split-key group vault (Shamir) | `client/src/crypto/shamir.ts` + `features/vault/` | `BigInt` polynomial splitting over prime field $GF(2^{521} - 1)$ ($N$ shares, $K$ threshold) via single-recipient `"key-share"` envelopes |
| **4.1** | Code snippet formatting | `client/src/features/chat/CodeBlock.tsx` | Regex detection for fenced/language keywords + lightweight tokenizer with line numbers |
| **4.2** | Shared whiteboard & live code pad | `client/src/features/whiteboard/`, `features/codepad/` | Canvas stroke deltas & text diffs sent inside `"whiteboard"` / `"codepad"` envelopes |
| **4.3** *(Optional — Final Task)* | P2P Direct Mode & Dead-Drop | `client/src/net/webrtc.ts` + `features/deaddrop/` | Optional WebRTC DataChannel P2P transport + hybrid-encrypted, signed `.e2ee.json` envelope bundle export/import across devices |

---

## 5. Repository Folder Structure

```text
e2ee-chat-web/
├── docs/
│   ├── master_feature_specifications.md   # Original Java feature specification
│   └── ARCHITECTURE.md                    # This document
│
├── server/                                # Node.js + TypeScript + "ws" blind relay server (dev: tsx watch src/index.ts)
│   ├── package.json
│   ├── tsconfig.json
│   ├── vitest.config.ts                   # Vitest configuration for server unit/integration tests
│   └── src/
│       ├── index.ts                       # HTTP health endpoint + WebSocketServer bootstrap
│       ├── relay.ts                       # Room registry (max 6 members/room) & blind JSON envelope forwarding
│       ├── validator.ts                   # Structural envelope check (v, type, roomId, from) without inspecting ct
│       └── relay.test.ts                  # Relay unit/integration tests (Vitest)
│
└── client/                                # Vite + React + TypeScript frontend
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts
    ├── index.html
    └── src/
        ├── main.tsx
        ├── App.tsx
        │
        ├── crypto/                        # ALL cryptography isolated here (Web Crypto API only)
        │   ├── index.ts                   # Public barrel exports for the crypto layer
        │   ├── encoding.ts                # Base64 <-> Uint8Array & UTF-8 helpers
        │   ├── rsa.ts                     # RSA-OAEP 2048 (SHA-256) keygen, SPKI export/import, key wrap/unwrap
        │   ├── signing.ts                 # ECDSA P-256 (SHA-256) non-extractable keygen, SPKI export/import, canonical sig sign/verify
        │   ├── aes.ts                     # AES-256-GCM keygen, 12B IV generation, encrypt/decrypt
        │   ├── envelope.ts                # WireEnvelope builder/parser & hybrid encrypt/decrypt orchestration
        │   ├── fingerprint.ts             # SHA-256 safety fingerprint (both keys per peer) & MITM key-change detector
        │   ├── padding.ts                 # Fixed 8,192-byte frame padding & dummy payload generator
        │   ├── duress.ts                  # PBKDF2-SHA-256 AES-GCM local vault encryption (history + contacts), duress check & local-only IndexedDB/storage wipe
        │   ├── shamir.ts                  # Shamir's Secret Sharing (split / reconstruct via BigInt over GF(2^521 - 1))
        │   └── __tests__/                 # Unit tests for every crypto module (Vitest + Web Crypto)
        │       ├── encoding.test.ts
        │       ├── rsa.test.ts
        │       ├── signing.test.ts
        │       ├── aes.test.ts
        │       ├── envelope.test.ts
        │       ├── fingerprint.test.ts
        │       ├── padding.test.ts
        │       ├── duress.test.ts
        │       └── shamir.test.ts
        │
        ├── net/                           # Transport layer (opaque WireEnvelope in/out)
        │   ├── wsClient.ts                # WebSocket connection, room join, envelope send/receive
        │   ├── trafficPadder.ts           # Fixed-interval dummy packet scheduler
        │   └── webrtc.ts                  # Optional WebRTC DataChannel P2P transport
        │
        ├── state/                         # Client session, peer keybook, MITM alerts, ephemeral store
        │   ├── sessionStore.ts            # Local userId, IndexedDB non-extractable RSA + ECDSA CryptoKeys, peer key pairs, trust state
        │   └── decoyData.ts               # Harmless mock chat logs shown in Duress Panic Mode
        │
        ├── features/                      # UI + feature workflows (call crypto/ only, never crypto.subtle)
        │   ├── auth/                      # Account register/login, vault unlock/lock, normal vs. duress password setup
        │   ├── chat/                      # Message timeline, composer, ephemeral timers, code snippet renderer
        │   ├── files/                     # Chunked zero-knowledge file uploader & reassembler
        │   ├── security/                  # Key verification modal, safety fingerprint & MITM warning banner
        │   ├── vault/                     # Shamir split-key vault create/share/unlock UI
        │   ├── whiteboard/                # Encrypted collaborative HTML5 Canvas
        │   ├── codepad/                   # Encrypted live collaborative code editor
        │   └── deaddrop/                  # Optional (Task 4.3): hybrid-encrypted, signed .e2ee.json Dead-Drop bundle export/import
        │
        └── components/                    # Shared layout, badges, modal primitives
```

---

## 6. Security Boundaries & Presentation Notes

1. **What the Blind Relay Sees:** Metadata only—**who** (connection IP/port, registered usernames, authenticated `from`), **to whom** (`roomId`, `wrappedKeys` recipient keys, offline mailbox queue ownership), **when** (envelope `ts`, login/session and queue timestamps), and **size** (frame and queued envelope byte lengths, normalized to 8,192 bytes when padded), plus `type`, `sig`, and registered public keys. The server **never persists readable content, only short-lived undelivered ciphertext** (plus account records), and never sees plaintext messages, filenames, whiteboard strokes, code edits, Shamir shares, or private/AES keys.
2. **Mitigating Metadata Leakage:** `"dummy"` frames sent at fixed intervals + `pad` normalization to **8,192-byte** frames reduce packet-timing and message-length correlation.
3. **Mitigating Malicious Relay (Key Substitution / MITM) & Sender Spoofing:** Because the relay distributes `"hello"` announcements and serves user directory lookups, a compromised server could attempt to substitute a peer's public keys at registration, lookup, or `"hello"`. Computing and visually comparing `fingerprint.ts` (`SHA-256` over the sorted concatenation of both RSA-OAEP and ECDSA P-256 public keys of each peer) out-of-band detects MITM substitution, mid-session or new-device key changes trigger an immediate UI alert, and ECDSA `sig` verification drops any envelope with a missing or invalid signature. When a peer's key change triggers a block, that peer is excluded from encryption (and their incoming non-hello envelopes are dropped) until the user accepts or rejects the key change.
4. **In-Memory Ephemerality & Key Storage:** Self-destructing messages (`expiresAt`) are ephemeral in memory only—removed from React state when their timer expires and **never** written to IndexedDB or any persistent storage; files are decrypted solely in memory before browser Blob download. Both private keys stay non-extractable `CryptoKey` objects in IndexedDB (alongside pinned peer keys, verified fingerprints, and the replay-protection signature cache), while chat history and contact data are encrypted at rest with AES-GCM under the password-derived vault key (unlocked at login and locked at logout). Triggering a duress wipe (Feature 3.4) deletes only local device data and does not delete the server account.

---

## 7. Accounts, Persistent Identity and Local Storage

### 7.1 Accounts & Server Storage
- **Username Rules:** Users register with a unique username of **3–32 characters** containing only ASCII letters, digits, and underscores (`^[A-Za-z0-9_]{3,32}$`). Usernames are **compared case-insensitively**, so `"Alice"` and `"alice"` refer to the same account.
- **Storage Interface (`node:sqlite` + JSON Fallback):** The server persists account records behind an explicit storage interface backed by Node's built-in `node:sqlite` module (**no native SQLite add-ons**, because native add-ons fail to install on Windows with Node 26). In environments where `node:sqlite` is unavailable, a JSON-file implementation behind the same storage interface is used instead.
- **Account Record Schema:**
  - `username` (unique, case-insensitive)
  - `passwordHash` & `passwordSalt`: `crypto.scrypt` hash of the client-derived login secret with a random per-account salt (**Node's built-in `crypto.scrypt` is allowed on the server only**; the client rule of **Web Crypto API only** still holds)
  - `createdAt`: account creation timestamp
  - `rsaPublicKeySpki`: the account's registered RSA-OAEP 2048 SPKI public key
  - `ecdsaPublicKeySpki`: the account's registered ECDSA P-256 SPKI public key

### 7.2 Blind Passwords & Domain-Separated Vault Key
The client **never** sends the user's real password over the network. Instead, it performs two independent key derivations from the password using Web Crypto `PBKDF2` (`SHA-256`, `310,000` iterations):

1. **Login Secret (Sent to Server):**
   - Derived with `PBKDF2-SHA-256` (`310,000` iterations) using deterministic domain salt `"e2ee-auth:" + lowercase(username)`.
   - Only this derived login secret is transmitted to the server on registration or login; the server hashes it again with `crypto.scrypt` and a random salt before storing or verifying.
2. **Local Vault Key (Kept Strictly Client-Side):**
   - Derived from the **same password** using `PBKDF2-SHA-256` (`310,000` iterations) with a **different random per-device salt** (stored locally on the device) and the domain-separation label `"vault"`, yielding an AES-256-GCM key used strictly for local IndexedDB encryption.

> **Why separate keys are required:** Because the server receives the login secret and knows the deterministic authentication salt (`"e2ee-auth:" + lowercase(username)`), reusing the login secret or its derivation for local storage would allow a compromised or malicious server (or anyone capturing login traffic) to decrypt the user's local IndexedDB vault. Deriving the local vault key with the distinct `"vault"` label and a random per-device salt guarantees that the login secret cannot decrypt local data.

### 7.3 Sessions, Authenticated Sockets & Rate Limiting
- **Session Tokens:** A successful login returns a cryptographically random session token held strictly in memory by the server with a **12-hour expiry**, renewed while the user remains connected.
- **Authenticated WebSockets:** The WebSocket connection authenticates using this session token. Once authenticated:
  - The relay **rejects** any frame whose `from` field does not match the authenticated username of that socket.
  - The relay **rejects** any frame whose `roomId` targets a 1:1 direct chat that the authenticated user is not a participant of.
- **Login Rate Limiting:** Failed login attempts are rate-limited to **5 failed attempts per username and IP**, triggering a **5-minute lock** before further attempts are accepted.

#### 7.3.1 Account HTTP API & Auth Control Frames
- **HTTP Endpoints (JSON only, 8 KiB max body, CORS restricted to `ALLOWED_ORIGIN`):**
  - `POST /api/register` — `{ username, loginSecret, rsaPublicKeySpki, ecdsaPublicKeySpki }` → `201` (no token issued; `409` on case-insensitive duplicate; rate-limited to 10/IP/hour).
  - `POST /api/login` — `{ username, loginSecret }` → `200 { token, expiresAt, username, rsaPublicKeySpki, ecdsaPublicKeySpki }` (`401 "invalid username or password"` for both wrong password and unknown user; `429` after 5 failures per username+IP for 5 minutes).
  - `POST /api/logout` — `Authorization: Bearer <token>` → `200` (invalidates token).
  - `GET /api/users/:username/keys` — `Authorization: Bearer <token>` → `200` public keys or `404`.
  - `POST /api/keys` — `Authorization: Bearer <token>`, `{ loginSecret, rsaPublicKeySpki, ecdsaPublicKeySpki }` → `200` after re-verifying `loginSecret`.
  - `GET /health` — `200 { status: "ok" }`.
- **WebSocket Auth Control Frames:**
  - Client → Relay (must be first frame within 5s): `{"control":"auth","token":"..."}` (all other pre-auth frames are dropped).
  - Relay → Client: `{"control":"auth-ok","username":"..."}` on success; `{"control":"error","reason":"auth-failed"}` + close on failure; `{"control":"error","reason":"replaced"}` + close on the older socket when the same account authenticates a second socket.

### 7.4 Persistent Device Identity Keys & Multi-Device Key Rotation
- **Single-Generation Device Keys:** On registration on a device, the client generates the RSA-OAEP 2048 and ECDSA P-256 key pairs **once** and stores both pairs directly in **IndexedDB** as **non-extractable `CryptoKey` objects** via structured cloning (replacing the earlier in-memory-only note). The exported SPKI public keys are registered with the user's server account.
- **New-Device Key Rotation (Intended Behavior):** When a user logs into an existing account from a **new device**, that device does not export or transfer private keys from the old device—it generates **new** non-extractable RSA-OAEP and ECDSA P-256 key pairs locally and replaces the account's registered public keys on the server. Existing contacts then receive the **key-change warning from Feature 3.3** and must explicitly accept the new keys before encrypted communication with the new device continues. This behavior is **intended** and preserves non-extractability and MITM visibility.

### 7.5 Local History & IndexedDB Storage
- **IndexedDB Contents:** The client persists the following state in IndexedDB on the device:
  - Non-extractable device identity `CryptoKey` pairs (RSA-OAEP + ECDSA P-256)
  - Encrypted chat history
  - Encrypted contacts list
  - Pinned peer public keys
  - Verified peer fingerprints
  - Replay-protection signature cache (`seenSig` window)
- **Vault Encryption Lifecycle:** Chat history and contact data are encrypted at rest with **AES-GCM** under the password-derived **vault key** ([Section 7.2](#72-blind-passwords--domain-separated-vault-key)). The vault is **unlocked at login** (when the user enters their password) and **locked at logout** (clearing the in-memory vault key and decrypted state).
- **Ephemeral Exclusion:** **Self-destructing messages (Feature 3.1) are never written to IndexedDB or any persistent storage**—they exist only in volatile memory until their timer expires.

### 7.6 Conversations: Direct Chats, Group Rooms & User Directory
- **1:1 Direct Chats & Group Rooms:** Alongside existing **group rooms (maximum 6 members)**, the protocol supports **1:1 direct chats** addressed by username using a deterministic `roomId` constructed from the two sorted canonical usernames (e.g., `dm:<sortedUserA>:<sortedUserB>`).
- **User Directory Lookup:** A server directory endpoint returns a user's registered public keys (`rsaPublicKeySpki`, `ecdsaPublicKeySpki`) by username (case-insensitive) so peers can initiate encrypted 1:1 chats even before an interactive `"hello"` exchange.
- **Zero-Trust Key Pinning:** Even with directory lookups, clients **still pin peer keys locally and compare safety fingerprints (Feature 3.3)**, because a malicious or compromised server could lie and return substituted public keys.

### 7.7 Offline Delivery Mailbox (`A5`)
- **Bounded Per-Recipient Queue:** When a recipient is offline, the relay holds undelivered ciphertext envelopes in a bounded queue capped at **max 200 envelopes or 2 MiB per recipient**, with a **7-day expiry**.
- **Delivery & Acknowledgement:** On login (authenticated WebSocket connection), queued envelopes are delivered to the recipient, and the server **deletes each envelope only after the client acknowledges receipt**.
- **Persistence Invariant:** The server **never persists readable content, only short-lived undelivered ciphertext** (alongside account records).
- **Metadata Visible to the Server:**
  - **Who:** Authenticated sender (`from` / account username) and client IP/port.
  - **To whom:** Recipient username(s) (via direct-chat `roomId`, `wrappedKeys` recipient identifiers, and offline queue ownership).
  - **When:** Envelope `ts`, login/session activity timestamps, and queue enqueue/expiry/delivery timestamps.
  - **Size:** Individual frame byte sizes and total queued bytes per recipient (mitigated by Feature 3.5 fixed 8,192-byte padding when active).

### 7.8 Implementation Phases (`A2`–`A5`) & Feature Integration
- **A2 — Server Accounts & Authenticated Sockets:** Account storage interface (`node:sqlite` + JSON fallback), `crypto.scrypt` hashing of blind login secrets, register/login endpoints with rate limiting (5 failures / 5 min), 12-hour in-memory session tokens, and authenticated WebSockets enforcing `from` and direct-chat `roomId` membership.
- **A3 — Client Auth, Persistent Keys & Encrypted Local History:** Register/login UI, client-side PBKDF2 login-secret and `"vault"` key derivation, non-extractable identity keys stored once in IndexedDB, and IndexedDB persistence for AES-GCM encrypted chat history, pinned peer keys, verified fingerprints, and the replay-protection signature cache.
- **A4 — Contacts & Direct Chats:** User directory public-key lookup, encrypted local contacts store, deterministic sorted-username 1:1 direct-chat rooms, key pinning, and Feature 3.3 fingerprint/key-change workflows across devices.
- **A5 — Offline Mailbox:** Bounded per-recipient undelivered ciphertext queue (max 200 envelopes or 2 MiB, 7-day expiry), delivery on login, and per-envelope deletion upon client ACK.
- **Integration with Existing Security Features:** Features **3.1** (self-destructing messages, never persisted to storage), **3.2** (zero-knowledge file sharing), **3.4** (duress password), and **3.5** (traffic padding) build directly on this foundation. In particular, triggering the **duress password (Feature 3.4) wipes only the local device data (IndexedDB and browser storage) and does not delete the server account**.

### 7.9 What Accounts Do and Do Not Protect
- **What Accounts Protect:**
  - Prevent **username squatting** by reserving each username (case-insensitively) to its registered account.
  - Prevent **sender spoofing at the relay**, because authenticated WebSocket connections bind `from` to the logged-in username and restrict direct-chat `roomId` access to participants.
- **What Accounts Do Not Protect:**
  - **Malicious server key substitution:** A compromised or malicious server can still serve wrong public keys at registration or directory lookup; **only out-of-band fingerprint comparison (Feature 3.3) catches this**.
  - **Weak passwords:** Weak user passwords are the primary risk to local encrypted history, since an attacker with access to the device's IndexedDB can attempt offline brute-force against the PBKDF2-derived vault key.
  - **Password recovery:** **A forgotten password cannot be recovered**—without the password, neither the blind login secret nor the local AES-GCM vault key can be regenerated.
