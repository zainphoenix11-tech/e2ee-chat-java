import type { SafetyFingerprint } from "../../crypto/index.ts";

interface FingerprintDisplayProps {
  fingerprint: SafetyFingerprint;
  compact?: boolean;
}

/**
 * Renders a SafetyFingerprint (4 groups of 4 hex chars, 6 color blocks, 6 emoji).
 * Only public-key hashes are displayed; private keys are never accessed here.
 */
export function FingerprintDisplay({
  fingerprint,
  compact = false,
}: FingerprintDisplayProps) {
  return (
    <div className={`fingerprint-display ${compact ? "compact" : ""}`}>
      <div className="fingerprint-hex-groups" aria-label="Safety fingerprint hex">
        {fingerprint.groups.map((group, idx) => (
          <span key={`${group}-${idx}`} className="fingerprint-group">
            {group}
          </span>
        ))}
      </div>

      <div className="fingerprint-visuals">
        <div
          className="fingerprint-colors"
          aria-label="Safety fingerprint color blocks"
        >
          {fingerprint.colors.map((color, idx) => (
            <span
              key={`${color}-${idx}`}
              className="fingerprint-color-block"
              style={{ backgroundColor: color }}
              title={color}
            />
          ))}
        </div>

        <div className="fingerprint-emoji" aria-label="Safety fingerprint emoji">
          {fingerprint.emoji.map((symbol, idx) => (
            <span key={`${symbol}-${idx}`} className="fingerprint-emoji-item">
              {symbol}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}
