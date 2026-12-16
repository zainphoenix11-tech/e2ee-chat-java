export {
  base64ToBytes,
  base64ToUtf8,
  bytesToBase64,
  bytesToUtf8,
  toBufferBytes,
  utf8ToBase64,
  utf8ToBytes,
} from "./encoding.ts";

export {
  exportRsaPublicKeySpki,
  generateRsaKeyPair,
  importRsaPublicKeySpki,
  unwrapAesKey,
  wrapAesKey,
} from "./rsa.ts";

export {
  canonicalEnvelopeBytes,
  exportSigningPublicKeySpki,
  generateSigningKeyPair,
  importSigningPublicKeySpki,
  signEnvelope,
  verifyEnvelopeSignature,
  type SignableEnvelope,
} from "./signing.ts";

export {
  AES_GCM_IV_BYTES,
  decryptAesGcm,
  encryptAesGcm,
  generateAesKey,
  generateIv,
} from "./aes.ts";

export {
  buildHello,
  encryptForRecipients,
  openEnvelope,
  parseAndVerifyHello,
  type BuildHelloParams,
  type EncryptEnvelopeOptions,
  type HelloPayload,
  type TextPayload,
  type VerifiedHello,
} from "./envelope.ts";

export {
  computeSafetyFingerprint,
  FINGERPRINT_COLOR_PALETTE,
  FINGERPRINT_EMOJI_PALETTE,
  type IdentityPublicKeys,
  type SafetyFingerprint,
} from "./fingerprint.ts";

export {
  deriveLoginSecret,
  LOGIN_SECRET_BYTES,
  LOGIN_SECRET_ITERATIONS,
  LOGIN_SECRET_SALT_PREFIX,
} from "./auth.ts";

export {
  createVaultSalt,
  decryptRecord,
  deriveVaultKey,
  encryptRecord,
  VAULT_DOMAIN_LABEL,
  VAULT_ITERATIONS,
  VAULT_SALT_BYTES,
  type EncryptedVaultRecord,
} from "./vault.ts";

export {
  constantTimeEqualBytes,
  createDuressHashRecord,
  createDuressSalt,
  deriveDuressHash,
  DURESS_HASH_BYTES,
  DURESS_ITERATIONS,
  DURESS_SALT_BYTES,
  MIN_DURESS_PASSWORD_LENGTH,
  verifyDuressPassword,
  type DuressHashRecord,
} from "./duress.ts";

export {
  combine,
  SHAMIR_MAX_SECRET_BYTES,
  SHAMIR_MAX_SHARES,
  SHAMIR_MIN_THRESHOLD,
  SHAMIR_PRIME,
  split,
} from "./shamir.ts";

export {
  createVault,
  extractVaultIdFromBlob,
  openVault,
  VAULT_ID_BYTES,
  type CreatedGroupVault,
} from "./vault-share.ts";

export { randomHexId, sha256Hex } from "./hash.ts";
