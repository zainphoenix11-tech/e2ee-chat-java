# Master Feature Specifications: Java E2EE Chat Application

## 1. Project Overview & Architectural Guidelines for AI Assistants
- **Target Platform:** Desktop Java (Java 17+, Swing/JavaFX for UI).
- **Core Architecture:** Client-Server model using raw Java Sockets (`java.net.ServerSocket`, `java.net.Socket`) and multi-threading (`ExecutorService`).
- **Cryptographic Engine:** `javax.crypto` and `java.security` (AES for symmetric message encryption, RSA or Diffie-Hellman for asymmetric key exchange, SHA-256 for hashing).
- **Zero-Trust Rule:** The central server acts strictly as a blind relay. It never sees plaintext messages, decryption keys, or private keys.

---

## 2. Core Features

### 2.1 Core Multi-Client Networking
- **Description:** A central Java server that handles multiple concurrent client connections using thread pools (`ExecutorService`) and Sockets.
- **Why:** Proves understanding of low-level networking without relying on high-level frameworks or third-party chat APIs.
- **Implementation Requirements:**
  - `ChatServer` class listening on a specific port with an infinite loop calling `serverSocket.accept()`.
  - Dedicated `ClientHandler` runnable/thread for each connected socket to read incoming input streams and broadcast to other clients.
  - `ChatClient` class maintaining a reader thread to listen for server broadcasts asynchronously.

### 2.2 End-to-End Encryption (E2EE) Foundation
- **Description:** Client-side generation of cryptographic keys, secure key exchange, and AES message encryption.
- **Why:** Ensures total privacy against server-side snooping or database breaches.
- **Implementation Requirements:**
  - Generate an RSA key pair (`KeyPairGenerator`) on client startup.
  - Exchange public keys via the server upon connection.
  - Encrypt outgoing text messages with AES symmetric keys (or session keys established via Diffie-Hellman).
  - Decrypt incoming byte arrays exclusively on the receiver's client using their private key/secret.

---

## 3. Advanced Security & Privacy Features

### 3.1 Self-Destructing Messages (Ephemeral Chat)
- **Description:** Decrypted messages automatically wipe from the receiver's screen and RAM after a user-defined timer (e.g., 10 seconds).
- **Why:** Prevents physical shoulder-surfing or local screen history leaks.
- **Implementation Requirements:**
  - Attach a timestamp or expiration header to the decrypted message payload object.
  - Utilize `javax.swing.Timer` or a background scheduled task to clear the UI component text and overwrite the string in memory after timeout.

### 3.2 Zero-Knowledge File & Code Sharing
- **Description:** Securely send `.java`, `.pdf`, or image files in encrypted chunks over sockets without the server inspecting or storing file data.
- **Why:** Extends E2EE beyond text to arbitrary binary payloads.
- **Implementation Requirements:**
  - Read file into byte arrays, encrypt chunks using AES, prefix with chunk metadata (filename, sequence number, total chunks).
  - Stream chunks over the socket stream; recipient reassembles and decrypts locally before writing to disk.

### 3.3 Key Verification & MITM Alerts
- **Description:** Generates a unique visual fingerprint (short hash via SHA-256) for each chat session to detect Man-in-the-Middle attacks.
- **Why:** Protects against malicious server administrators swapping out public keys.
- **Implementation Requirements:**
  - Compute `SHA-256(PublicKeyA + PublicKeyB)` and display as a shortened hex string or visual icon color scheme.
  - Trigger an immediate warning alert if a public key changes mid-session unexpectedly.

### 3.4 Duress Password (Panic Wipe Mode)
- **Description:** A dual-password login system where entering a "Duress Password" secretly wipes local keys and chat history while loading harmless decoy messages.
- **Why:** High-impact privacy defense against coercion.
- **Implementation Requirements:**
  - Store a hashed version of both the normal password and duress password locally.
  - On login matching duress hash: execute file deletion routines (`File.delete()`, clear config stores) and initialize UI with mock/decoy chat logs.

### 3.5 Traffic Padding (Anti-Metadata Analysis)
- **Description:** Disguising network activity by sending encrypted dummy packets of uniform size at fixed intervals.
- **Why:** Defeats traffic analysis attacks that guess message content or frequency based on packet size.
- **Implementation Requirements:**
  - Use `ScheduledExecutorService` to periodically send dummy byte blocks over the socket stream if no real message is sent.
  - Recipient client checks a packet header flag, silently drops dummy packets, and renders only legitimate payloads.

### 3.6 Split-Key Group Vault (Shamir’s Secret Sharing)
- **Description:** Threshold cryptography where a sensitive file's decryption key is mathematically split among group members.
- **Why:** Introduces advanced cryptographic concepts (Shamir's Secret Sharing) requiring multiple members to cooperate to unlock secrets.
- **Implementation Requirements:**
  - Implement polynomial evaluation over finite fields (`BigInteger`) to split a secret key into $N$ shares requiring $K$ thresholds.
  - Distribute shares to online group members via encrypted channels; reconstruct key only when $K$ shares are submitted.

---

## 4. Developer & Usability Features

### 4.1 Built-in Code Snippet Formatting
- **Description:** Automatic detection and rendering of pasted source code (Java/Python) with syntax formatting and line numbers.
- **Why:** Tailors the app specifically for developer study groups and collaboration.
- **Implementation Requirements:**
  - Regex detection for code blocks (e.g., markdown triple backticks or keywords like `public class`, `def `).
  - Render inside a custom styled text pane (`JTextPane`) with syntax highlighting tokenizers.

### 4.2 Encrypted Shared Whiteboard / Live Code Pad
- **Description:** Real-time collaborative canvas or text editor built directly inside the chat window.
- **Why:** Transforms the app into an interactive remote collaboration tool.
- **Implementation Requirements:**
  - Capture mouse draw coordinates or text change events, serialize to JSON, encrypt with session key, and broadcast over sockets.
  - Render incoming coordinate payloads onto a JavaFX/Swing Canvas component in real-time.

### 4.3 P2P Direct LAN Mode & Dead-Drop
- **Description:** Offline peer discovery and encrypted communication over local Wi-Fi bypassing the central server.
- **Why:** Provides emergency off-grid communication when internet connectivity fails.
- **Implementation Requirements:**
  - Use `MulticastSocket` and UDP packets for local IP discovery on a predefined port.
  - Establish a direct peer-to-peer TCP connection once discovered, running the same E2EE handshake locally.