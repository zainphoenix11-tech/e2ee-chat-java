# Live Presentation Demo Script

A clean ~8–10 minute walkthrough using **1 server terminal** and **2 or 3 desktop client windows** (`alice`, `bob`, and optionally `carol`) on one machine (`127.0.0.1`).

---

## 0. Pre-Demo Setup (Before Presenting)

1. Verify tests pass and build the runnable JARs:
   ```powershell
   .\test.ps1
   .\build-jar.ps1
   ```
2. Optional clean slate (if you want fresh accounts for the live demo):
   - Remove `server-data\` in the repo and any old test accounts under `%USERPROFILE%\.e2ee-chat\`.
3. Start the server in Terminal 1:
   ```bat
   run-server.bat 9090
   ```
   Expected output:
   `ChatServer listening on port 9090 (account auth enabled, TLS: OFF)`
4. Launch two client windows (Terminals 2 and 3):
   ```bat
   run-client.bat
   ```
   *(Optionally launch a 3rd client window for `carol` when showing group rooms or Shamir 2-of-3 shares.)*

---

## 1. Account Registration & Encrypted Local Vault (`J4`) — 1 min

1. In **Window 1**, click **Register**, enter:
   - Host: `127.0.0.1`, Port: `9090`
   - Username: `alice`, Password: `<password>`, Confirm: `<password>`
   - Initial Room: `general`
   - Click **Create Account**.
2. In **Window 2**, click **Register** and create `bob` in room `general`.
3. **Point out:**
   - The client derives `loginSecret` locally with 310,000 PBKDF2 iterations — the password never leaves the client.
   - RSA-2048 and ECDSA P-256 identity keys are generated locally and encrypted into `%USERPROFILE%\.e2ee-chat\<username>\` with AES-256-GCM.

---

## 2. E2EE Messaging & "What Server Sees" (`J1`, `J2`) — 1.5 min

1. In **alice**'s window, click **What Server Sees** in the top toolbar to open the live frame inspector side-by-side.
2. In `general`, send a message from **alice**: `"Hello Bob, this is end-to-end encrypted!"`.
3. **Point out in "What Server Sees":**
   - The server only routes `type=text`, `roomId=general`, `from=alice`.
   - `ct` is opaque AES-256-GCM ciphertext, `wrappedKeys` shows `alice` and `bob`, and `pad` pads frames to **8,192 bytes** when Traffic Padding is enabled.
   - Also mention **Traffic Monitor** in the top toolbar: shows fixed 8,192-byte real and idle `dummy` frame timing.

---

## 3. Out-of-Band Key Verification & MITM Protection (`J3`) — 1 min

1. In **alice**'s right-hand member list (or sidebar), select `bob` and click **Verify Peer**.
2. In **bob**'s window, select `alice` and click **Verify Peer**.
3. **Show the audience:** Both dialogs display the exact same **4×4 hex groups**, **6 color blocks**, and **6 words**.
4. Click **Mark as verified** on both windows -> the **Verified** badge appears.
5. **Explain:** If a peer's public keys ever change unexpectedly (or mismatch the server directory), the peer is immediately **BLOCKED** and a red **KeyChangeBanner** prompts **Accept new key** or **Keep old key**.

---

## 4. Contacts, Offline Mailbox, Self-Destruct & Code Snippets (`J5`, `J6`, `J12`) — 2 min

1. In **alice**'s left sidebar under **Contacts**, click **+ Add** and add `bob`.
   - Select the `dm:alice:bob` direct chat.
2. **Offline Mailbox demo (optional quick check):**
   - Close **bob**'s window (or click **Log Out**). Notice the yellow offline warning banner in `alice`'s DM.
   - Send `"Offline message for Bob"` from `alice` -> the server queues the encrypted envelope in `OfflineMailboxStore`.
   - Log back in as `bob` -> `bob` sends `READY`, receives and decrypts the message, saves it to his encrypted vault, and sends `MAILBOX_ACK`.
3. **Self-Destruct + Syntax-Highlighted Code (`J6`):**
   - In **alice**'s composer, change the timer dropdown from **Off** to **10s**.
   - Paste a fenced Java snippet (use `Shift+Enter` for newlines):
     ````text
     ```java
     public static int add(int a, int b) {
         return a + b;
     }
     ```
     ````
   - Press `Enter` to send.
   - **Point out:** Line numbers, Java syntax highlighting, **Copy** button, live `10s` countdown, and automatic removal + `byte[]` zeroing when it reaches `0s` (never persisted to disk).

---

## 5. Encrypted File Sharing & Collaborative Tabs (`J8`, `J10`) — 1.5 min

1. **Encrypted File Sharing (`J8`):**
   - In the `dm:alice:bob` chat (both online), click **Send File...** and pick a small `.png`, `.pdf`, `.java`, or `.txt` file.
   - Show the progress bar and **Save** prompt on `bob`'s side (32 KiB encrypted chunks + full-file SHA-256 verification).
2. **Whiteboard & Code Pad (`J10`):**
   - Switch to the **Whiteboard** tab in both windows; draw strokes in `alice`'s window and watch them appear live in `bob`'s window over signed E2EE `whiteboard` envelopes.
   - Switch to the **Code Pad** tab; edit code in `alice`'s pad and show live LWW sync (`rev #...`) in `bob`'s window.

---

## 6. Shamir Group Vault & Duress Mode (`J7`) — 1.5 min

1. **Shamir Split-Key Group Vault (`J7`):**
   - Click **Group Vault** in the top toolbar.
   - Enter a secret (e.g., `"Launch codes: 42-99-17"`), set Total **N = 3**, Threshold **K = 2** (or **2 of 2** if using 2 windows; **2 of 3** with `carol` open), and click **Create Vault**.
   - Copy the encrypted vault blob and send individual `key-share` shares to peers (each wrapped for **one** recipient only).
   - In **bob**'s **Group Vault**, combine the vault blob + **K** shares and click **Unlock Vault** to recover the secret (mention that **K - 1** shares reveal zero bits).
2. **Duress Panic Wipe (save for the end of the demo!):**
   - In **alice**'s **Settings**, set a Duress Password (e.g. `panic99`).
   - Click **Log Out**, then log in as `alice` with `panic99`.
   - **Point out:** Zero network calls, `%USERPROFILE%\.e2ee-chat\alice\` is wiped, and a realistic **offline decoy chat** opens immediately.

---

## 7. Direct P2P LAN Mode (`J11`) & Optional TLS (`J13`) — 1 min

1. **P2P LAN Mode (`J11`):**
   - Stop the server (`Ctrl+C` in Terminal 1), or click **P2P LAN Mode** on `LoginFrame` (or **LAN / P2P** inside `ChatFrame`).
   - Show UDP multicast discovery (`230.0.0.1:45678`) or enter `127.0.0.1:<port>` in **Connect to IP**.
   - Send a message with the green **Direct P2P** badge active — zero central server required.
2. **Optional TLS (`J13`):**
   - Mention that while localhost runs plain TCP by default, running `keytool` + `--tls --keystore certs\server.p12` wraps the socket in `SSLServerSocket` / `SSLSocket` (TLS 1.3 / 1.2) to protect control metadata as well.
