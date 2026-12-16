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
