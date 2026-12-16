import type { SafetyFingerprint } from "../../crypto/index.ts";
import type { KeyChangeReason } from "../../state/peerRegistry.ts";
import { FingerprintDisplay } from "./FingerprintDisplay.tsx";

export interface VerifyPeerModalProps {
  peerName: string;
  fingerprint: SafetyFingerprint | null;
  pendingFingerprint?: SafetyFingerprint | null;
  isVerified: boolean;
  isBlocked?: boolean;
  keyChangeReason?: KeyChangeReason;
  onMarkVerified: () => void;
  onAcceptNewKey?: () => void;
  onKeepOldKey?: () => void;
  onClose: () => void;
}

/**
 * Out-of-band key verification panel for comparing a peer's safety
 * fingerprint over a separate channel (call or in person).
 * Opens in any state, including when a peer's keys changed or mismatched
 * the server directory, displaying both fingerprints side by side.
 */
export function VerifyPeerModal({
  peerName,
  fingerprint,
  pendingFingerprint = null,
  isVerified,
  isBlocked = false,
  keyChangeReason,
  onMarkVerified,
  onAcceptNewKey,
  onKeepOldKey,
  onClose,
}: VerifyPeerModalProps) {
  const showKeyChangeComparison = Boolean(isBlocked && pendingFingerprint);

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="verify-modal-title"
    >
      <div
        className={`verify-modal ${showKeyChangeComparison ? "verify-modal-wide" : ""}`}
      >
        <div className="verify-modal-header">
          <div>
            <h3 id="verify-modal-title">Verify {peerName}</h3>
            {showKeyChangeComparison ? (
              <span className="verify-badge blocked">Key changed (blocked)</span>
            ) : (
              <span
                className={
                  isVerified ? "verify-badge verified" : "verify-badge unverified"
                }
              >
                {isVerified ? "Verified" : "Not verified"}
              </span>
            )}
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={onClose}
            aria-label="Close verification panel"
          >
            Close
          </button>
        </div>

        {showKeyChangeComparison && pendingFingerprint ? (
          <>
            <p className="verify-instructions verify-warning-text">
              {keyChangeReason === "directory-mismatch"
                ? `The keys ${peerName} sent do not match the keys the server has registered for ${peerName}. Compare both fingerprints with ${peerName} over a separate channel (call or in person) before deciding.`
                : `${peerName}'s keys changed since you last trusted them (for example, a new device or possible interception). Compare both fingerprints with ${peerName} over a separate channel (call or in person) before deciding.`}
            </p>

            <div className="verify-compare-grid">
              <div className="verify-compare-card">
                <h4>Fingerprint you trusted before</h4>
                {fingerprint ? (
                  <FingerprintDisplay fingerprint={fingerprint} compact />
                ) : (
                  <p className="field-hint">No prior fingerprint available.</p>
                )}
              </div>
              <div className="verify-compare-card verify-compare-new">
                <h4>Fingerprint of the new keys</h4>
                <FingerprintDisplay fingerprint={pendingFingerprint} compact />
              </div>
            </div>

            <div className="verify-modal-actions verify-modal-decision-actions">
              <button
                type="button"
                className="btn-secondary"
                onClick={onKeepOldKey}
              >
                Keep old key
              </button>
              <button
                type="button"
                className="btn-danger"
                onClick={onAcceptNewKey}
              >
                Accept new key
              </button>
            </div>
          </>
        ) : (
          <>
            <p className="verify-instructions">
              Compare this code with {peerName} using a DIFFERENT channel (call,
              in person). If it matches on both screens, nobody is intercepting.
            </p>

            {fingerprint && <FingerprintDisplay fingerprint={fingerprint} />}

            <div className="verify-modal-actions">
              <button
                type="button"
                className="btn-primary"
                onClick={onMarkVerified}
              >
                Mark as verified
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
