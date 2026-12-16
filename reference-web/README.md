# Web E2EE Chat Application

Architecture specification: [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)

## Prerequisites (Windows)

- Node.js v26+ (`node -v`)
- npm (`npm -v`)
- PowerShell 5.1

## Install Dependencies (Windows PowerShell)

```powershell
npm run install:all
```

Or install each workspace manually:

```powershell
npm install
npm --prefix client install
npm --prefix server install
```

## Run Development Servers (Windows PowerShell)

Start both the Vite client (`http://localhost:5173`) and WebSocket relay server (`ws://localhost:8080`) together:

```powershell
npm run dev
```

Or run them in separate PowerShell terminals:

```powershell
npm --prefix server run dev
npm --prefix client run dev
```

## Run Tests (Windows PowerShell)

```powershell
npm test
```

Or run client and server tests individually:

```powershell
npm --prefix client test
npm --prefix server test
```

## Self-Destructing Messages: Honest Security Limits

When a self-destruct timer (`5s`, `10s`, `30s`, or `1m`) is selected, the message carries a signed `expiresAt` timestamp, is never written to IndexedDB, and is removed from React state with its `Uint8Array` buffer zeroed (`.fill(0)`) at expiry. However:

- **JavaScript garbage collection & browser copies:** JavaScript strings are immutable and DOM/React text nodes can retain transient copies in browser memory until garbage collected, so memory erasure cannot be strictly guaranteed.
- **Screen capture:** No web application can prevent a recipient from taking a screenshot or photographing the screen with another device.

## Duress Password (Panic Wipe): Honest Security Limits

Entering the configured duress password at login deletes only this account's local IndexedDB data (`keys`, `vault`, `history`, `meta`) and clears this app's `localStorage` and `sessionStorage` on **this device**, then opens an offline decoy view without contacting the server. However:

- **Other devices & peer copies:** Local wiping on this browser cannot erase messages, contacts, or backups stored on peer devices or other devices where you previously signed in.
- **Server account remains intact:** Because the blind relay server is never contacted during a duress login, the server-side account record is not deleted. After the local wipe, the local duress hash in `"meta"` is also deleted, so entering that same duress password again later will hit the server and fail with the generic login error.

## Project status

Zero-trust end-to-end encrypted chat, web version (Vite + React + TypeScript client, Node.js + ws relay server). The server is a blind relay: it forwards encrypted frames and never sees plaintext or private keys.

Implemented:
- Multi-client WebSocket relay with rooms (up to 6 members) and 1:1 direct chats
- End-to-end encryption: RSA-OAEP 2048 key wrapping + AES-256-GCM, per-message hybrid encryption (Web Crypto API only)
- ECDSA P-256 signatures on every message (sender authentication, replay protection)
- Safety fingerprints (SHA-256), manual verification, and key-change (MITM) alerts that block a peer until the user decides
- User accounts: unique usernames, blind password login (PBKDF2 login secret, scrypt on the server), rate limiting, session tokens
- Persistent identity keys and encrypted local history (IndexedDB, AES-GCM, key derived from the password)
- Contacts and direct chats with key-directory checks
- Self-destructing messages with countdown (with documented limits)
- Duress password: a second password wipes local data and opens an offline decoy chat (local device only, with documented limits)
- Shamir's Secret Sharing group vault (K-of-N shares over the prime field 2^521 - 1) with single-recipient "key-share" envelopes
- Encrypted file sharing in encrypted chunks with SHA-256 integrity check
- Encrypted shared whiteboard and live code pad (end-to-end encrypted drawing strokes and text, last-writer-wins code pad)
- Code snippet detection and syntax highlighting
- "Show what the server sees" developer panel to demonstrate the blind relay


Designed but not implemented in this submission: traffic padding, WebRTC peer-to-peer mode, offline message delivery.




Run: npm run install:all, then npm run dev, then open http://localhost:5173
Tests: npm test