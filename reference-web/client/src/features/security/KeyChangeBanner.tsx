import type { SafetyFingerprint } from "../../crypto/index.ts";
import type { KeyChangeReason } from "../../state/peerRegistry.ts";
import { FingerprintDisplay } from "./FingerprintDisplay.tsx";

export interface BlockedPeerAlert {
  userId: string;
  displayName: string;
  reason: KeyChangeReason;
  oldFingerprint: SafetyFingerprint;
  newFingerprint: SafetyFingerprint;
}

interface KeyChangeBannerProps {
  alert: BlockedPeerAlert;
  onAcceptNewKey: (userId: string) => void;
  onKeepOldKey: (userId: string) => void;
}

/**
 * Full-width MITM warning banner shown whenever a known peer announces
 * different public keys (or keys differing from the server directory).
 * Stays visible until resolved.
 */
export function KeyChangeBanner({
  alert,
  onAcceptNewKey,
  onKeepOldKey,
}: KeyChangeBannerProps) {
  const headline =
    alert.reason === "directory-mismatch"
      ? `The keys ${alert.displayName} sent do not match the keys the server has registered for ${alert.displayName}. Messages to and from ${alert.displayName} are blocked until you decide.`
      : `Security warning: ${alert.displayName}'s keys changed. Messages to and from ${alert.displayName} are blocked until you decide.`;

  return (
    <div className="mitm-banner" role="alert">
      <div className="mitm-banner-top">
        <p className="mitm-banner-message">
          <strong>{headline}</strong>
        </p>
        <div className="mitm-banner-actions">
          <button
            type="button"
            className="btn-danger"
            onClick={() => onAcceptNewKey(alert.userId)}
          >
            Accept new key
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => onKeepOldKey(alert.userId)}
          >
            Keep old key
          </button>
        </div>
      </div>

      <div className="mitm-fingerprints-compare">
        <div className="mitm-fp-box">
          <span className="mitm-fp-label">
            {alert.reason === "directory-mismatch"
              ? "Server directory fingerprint"
              : "OLD fingerprint"}
          </span>
          <FingerprintDisplay fingerprint={alert.oldFingerprint} compact />
        </div>
        <div className="mitm-fp-box">
          <span className="mitm-fp-label">NEW fingerprint</span>
          <FingerprintDisplay fingerprint={alert.newFingerprint} compact />
        </div>
      </div>
    </div>
  );
}
