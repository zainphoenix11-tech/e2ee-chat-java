# E2EE Chat (Pure Java 17 Desktop)

A zero-dependency Java 17 desktop end-to-end encrypted chat application built using only the standard JDK (`java.net`, `javax.crypto`, `java.security`, and Swing).

## Prerequisites

- **JDK 17 or newer** (`java` and `javac` on `PATH`). Verify with `java -version`.
- **Windows PowerShell 5.1+** (for the root `.ps1` helper scripts).

## Project Layout

```text
src/com/e2ee/
  common/       Wire protocol framing, envelopes, control messages
  crypto/       RSA-OAEP, AES-GCM, ECDSA P-256, fingerprints, Shamir SSS
  server/       TCP blind-relay server, room registry, accounts, rate limits
  client/       Socket client, reconnect logic, P2P LAN transport, managers
  client/ui/    Dark-theme Swing UI frames, dialogs, whiteboard, code pad
  client/store/ Per-account AES-GCM encrypted local vault and stores
  test/         Built-in TestRunner and AllTests suite (no JUnit)
docs/           Specs, architecture mapping, and phase plan
reference-web/  Read-only TypeScript reference implementation
```

## Build, Test, and Run

From the repository root in PowerShell:

```powershell
# Compile all Java sources to out/
.\build.ps1

# Build and run the test suite (com.e2ee.test.AllTests)
.\test.ps1

# Start the relay server (default port 9090; implemented in Phase J1)
.\run-server.ps1 9090

# Start a desktop client (implemented in Phase J1)
.\run-client.ps1
```

## Current Status

- **Phase J0 (Skeleton):** Package structure, PowerShell build/test/run scripts, `TestRunner` / `AllTests` smoke test, and architecture documentation ([docs/ARCHITECTURE_JAVA.md](docs/ARCHITECTURE_JAVA.md)).
- See [docs/JAVA_REBIRTH_PLAN.md](docs/JAVA_REBIRTH_PLAN.md) for the full phase roadmap (`J0`–`J13`).
