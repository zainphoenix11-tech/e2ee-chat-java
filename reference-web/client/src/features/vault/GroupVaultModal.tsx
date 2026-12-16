import { useState, type FormEvent } from "react";
import {
  createVault,
  openVault,
  SHAMIR_MAX_SHARES,
  SHAMIR_MIN_THRESHOLD,
  type CreatedGroupVault,
} from "../../crypto/index.ts";
import type { StoredReceivedShare } from "../../storage/index.ts";

export interface OnlineVaultContact {
  username: string;
  roomId: string;
}

export interface ShareAssignment {
  shareIndex: number;
  share: string;
  recipientUsername: string;
  roomId: string;
}

export interface GroupVaultModalProps {
  onlineContacts: OnlineVaultContact[];
  receivedShares: StoredReceivedShare[];
  onSendShares: (
    vaultId: string,
    threshold: number,
    total: number,
    assignments: ShareAssignment[],
  ) => Promise<string[]>;
  onClose: () => void;
}

interface CreatedVaultUiState extends CreatedGroupVault {
  n: number;
  k: number;
}

/**
 * Shamir Group Vault modal reachable from the logged-in header:
 * 1. Create: encrypts text with AES-256-GCM, splits the key into N Shamir shares
 *    (threshold K), shows copyable strings, and lets the user send share i to
 *    a selected online contact as a single-recipient `"key-share"` envelope.
 * 2. Received shares: lists encrypted-vault persisted `"key-share"` envelopes
 *    received from peers with a Copy button.
 * 3. Unlock: combines K+ shares with the vault blob to decrypt and display text.
 */
export function GroupVaultModal({
  onlineContacts,
  receivedShares,
  onSendShares,
  onClose,
}: GroupVaultModalProps) {
  const [secretText, setSecretText] = useState("");
  const [totalSharesInput, setTotalSharesInput] = useState(3);
  const [thresholdInput, setThresholdInput] = useState(2);
  const [createError, setCreateError] = useState<string | null>(null);
  const [isCreating, setIsCreating] = useState(false);
  const [createdVault, setCreatedVault] = useState<CreatedVaultUiState | null>(
    null,
  );
  const [selectedRecipients, setSelectedRecipients] = useState<
    Record<number, string>
  >({});
  const [isSendingShares, setIsSendingShares] = useState(false);
  const [sendStatusMsg, setSendStatusMsg] = useState<string | null>(null);
  const [sendErrorMsg, setSendErrorMsg] = useState<string | null>(null);

  const [unlockBlob, setUnlockBlob] = useState("");
  const [unlockSharesInput, setUnlockSharesInput] = useState("");
  const [isUnlocking, setIsUnlocking] = useState(false);
  const [unlockedText, setUnlockedText] = useState<string | null>(null);
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  async function copyText(key: string, value: string): Promise<void> {
    try {
      await globalThis.navigator?.clipboard?.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1600);
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  }

  async function handleCreateSubmit(
    event: FormEvent<HTMLFormElement>,
  ): Promise<void> {
    event.preventDefault();
    setCreateError(null);
    setSendStatusMsg(null);
    setSendErrorMsg(null);

    if (!secretText.trim()) {
      setCreateError("Please enter a secret message or key text to protect.");
      return;
    }

    const n = Number(totalSharesInput);
    const k = Number(thresholdInput);
    if (
      !Number.isInteger(n) ||
      !Number.isInteger(k) ||
      k < SHAMIR_MIN_THRESHOLD ||
      n < k ||
      n > SHAMIR_MAX_SHARES
    ) {
      setCreateError(
        `N and K must be integers satisfying ${SHAMIR_MIN_THRESHOLD} <= K <= N <= ${SHAMIR_MAX_SHARES}.`,
      );
      return;
    }

    setIsCreating(true);
    try {
      const vault = await createVault(secretText, n, k);
      setCreatedVault({ ...vault, n, k });

      // Pre-assign shares 1..N to available online contacts for convenience.
      const defaults: Record<number, string> = {};
      vault.shares.forEach((_, idx) => {
        if (idx < onlineContacts.length) {
          defaults[idx + 1] = onlineContacts[idx].username;
        } else {
          defaults[idx + 1] = "";
        }
      });
      setSelectedRecipients(defaults);
    } catch (err) {
      setCreateError(
        err instanceof Error ? err.message : "Failed to create group vault.",
      );
    } finally {
      setIsCreating(false);
    }
  }

  async function handleSendSharesClick(): Promise<void> {
    if (!createdVault) {
      return;
    }
    setSendStatusMsg(null);
    setSendErrorMsg(null);

    const assignments: ShareAssignment[] = [];
    createdVault.shares.forEach((share, idx) => {
      const shareIndex = idx + 1;
      const recipientUsername = selectedRecipients[shareIndex] ?? "";
      if (!recipientUsername) {
        return;
      }
      const contact = onlineContacts.find(
        (c) => c.username === recipientUsername,
      );
      if (contact) {
        assignments.push({
          shareIndex,
          share,
          recipientUsername: contact.username,
          roomId: contact.roomId,
        });
      }
    });

    if (assignments.length === 0) {
      setSendErrorMsg("Select at least one online contact to send shares to.");
      return;
    }

    setIsSendingShares(true);
    try {
      const sentTo = await onSendShares(
        createdVault.vaultId,
        createdVault.k,
        createdVault.n,
        assignments,
      );
      if (sentTo.length === 0) {
        setSendErrorMsg("No shares were sent (recipients went offline).");
      } else {
        setSendStatusMsg(
          `Sent ${sentTo.length} key-share envelope(s) to: ${sentTo.join(", ")}.`,
        );
      }
    } catch (err) {
      setSendErrorMsg(
        err instanceof Error ? err.message : "Failed to send shares.",
      );
    } finally {
      setIsSendingShares(false);
    }
  }

  async function handleUnlockSubmit(
    event: FormEvent<HTMLFormElement>,
  ): Promise<void> {
    event.preventDefault();
    setUnlockError(null);
    setUnlockedText(null);

    const blob = unlockBlob.trim();
    const shares = unlockSharesInput
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    if (!blob) {
      setUnlockError("Paste the vault blob first.");
      return;
    }
    if (shares.length < SHAMIR_MIN_THRESHOLD) {
      setUnlockError(
        `Provide at least ${SHAMIR_MIN_THRESHOLD} shares (one per line).`,
      );
      return;
    }

    setIsUnlocking(true);
    try {
      const plaintext = await openVault(blob, shares);
      if (plaintext === null) {
        setUnlockError(
          "Could not unlock vault: fewer than K shares, wrong shares, or invalid/tampered vault blob.",
        );
        return;
      }
      setUnlockedText(plaintext);
    } finally {
      setIsUnlocking(false);
    }
  }

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="group-vault-modal-title"
    >
      <div className="verify-modal group-vault-modal">
        <div className="verify-modal-header">
          <div>
            <h3 id="group-vault-modal-title">Shamir Group Vault</h3>
            <span className="field-hint">
              AES-256-GCM + Shamir Secret Sharing over GF(2^521 - 1)
            </span>
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={onClose}
            aria-label="Close group vault"
          >
            Close
          </button>
        </div>

        <div className="vault-sections">
          <section className="vault-section">
            <h4>1. Create Split-Key Vault</h4>
            {createError && (
              <div className="error-banner" role="alert">
                {createError}
              </div>
            )}
            <form
              className="entry-form"
              onSubmit={(e) => void handleCreateSubmit(e)}
            >
              <div className="field">
                <label htmlFor="vault-secret-input">Secret text</label>
                <textarea
                  id="vault-secret-input"
                  className="composer-input vault-textarea"
                  rows={3}
                  placeholder="Enter recovery phrase, launch code, or shared secret..."
                  value={secretText}
                  onChange={(e) => setSecretText(e.target.value)}
                  disabled={isCreating}
                />
              </div>

              <div className="vault-nk-row">
                <div className="field">
                  <label htmlFor="vault-n-input">Total shares (N: 2-6)</label>
                  <input
                    id="vault-n-input"
                    type="number"
                    min={SHAMIR_MIN_THRESHOLD}
                    max={SHAMIR_MAX_SHARES}
                    value={totalSharesInput}
                    onChange={(e) =>
                      setTotalSharesInput(Number(e.target.value))
                    }
                    disabled={isCreating}
                  />
                </div>
                <div className="field">
                  <label htmlFor="vault-k-input">Threshold (K: 2-N)</label>
                  <input
                    id="vault-k-input"
                    type="number"
                    min={SHAMIR_MIN_THRESHOLD}
                    max={SHAMIR_MAX_SHARES}
                    value={thresholdInput}
                    onChange={(e) => setThresholdInput(Number(e.target.value))}
                    disabled={isCreating}
                  />
                </div>
              </div>

              <button
                type="submit"
                className="btn-primary"
                disabled={isCreating}
              >
                {isCreating ? "Creating..." : "Create"}
              </button>
            </form>

            {createdVault && (
              <div className="vault-created-output">
                <div className="vault-output-row">
                  <span className="field-hint">
                    Vault ID: <code>{createdVault.vaultId}</code> (requires{" "}
                    {createdVault.k} of {createdVault.n} shares)
                  </span>
                </div>

                <div className="field">
                  <div className="vault-label-row">
                    <label htmlFor="vault-created-blob">Vault blob</label>
                    <button
                      type="button"
                      className="btn-secondary btn-compact"
                      onClick={() =>
                        void copyText("blob", createdVault.vaultBlob)
                      }
                    >
                      {copiedKey === "blob" ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <textarea
                    id="vault-created-blob"
                    className="composer-input vault-mono-box"
                    rows={2}
                    readOnly
                    value={createdVault.vaultBlob}
                  />
                </div>

                <div className="vault-shares-list">
                  {createdVault.shares.map((share, idx) => {
                    const shareIndex = idx + 1;
                    return (
                      <div key={shareIndex} className="vault-share-item">
                        <div className="vault-share-header">
                          <span className="field-hint">
                            Share {shareIndex} of {createdVault.n}
                          </span>
                          <div className="vault-share-controls">
                            <select
                              aria-label={`Recipient for share ${shareIndex}`}
                              className="vault-recipient-select"
                              value={selectedRecipients[shareIndex] ?? ""}
                              onChange={(e) =>
                                setSelectedRecipients((prev) => ({
                                  ...prev,
                                  [shareIndex]: e.target.value,
                                }))
                              }
                            >
                              <option value="">
                                {onlineContacts.length === 0
                                  ? "No online contacts"
                                  : "Select contact..."}
                              </option>
                              {onlineContacts.map((contact) => (
                                <option
                                  key={contact.username}
                                  value={contact.username}
                                >
                                  {contact.username}
                                </option>
                              ))}
                            </select>
                            <button
                              type="button"
                              className="btn-secondary btn-compact"
                              onClick={() =>
                                void copyText(`share-${shareIndex}`, share)
                              }
                            >
                              {copiedKey === `share-${shareIndex}`
                                ? "Copied"
                                : "Copy"}
                            </button>
                          </div>
                        </div>
                        <code className="vault-share-code">{share}</code>
                      </div>
                    );
                  })}
                </div>

                {sendErrorMsg && (
                  <div className="error-banner" role="alert">
                    {sendErrorMsg}
                  </div>
                )}
                {sendStatusMsg && (
                  <div className="success-banner" role="status">
                    {sendStatusMsg}
                  </div>
                )}

                <button
                  type="button"
                  className="btn-secondary"
                  disabled={isSendingShares || onlineContacts.length === 0}
                  onClick={() => void handleSendSharesClick()}
                >
                  {isSendingShares
                    ? "Sending shares..."
                    : "Send shares to contacts"}
                </button>
              </div>
            )}
          </section>

          <section className="vault-section">
            <h4>2. Received Shares ({receivedShares.length})</h4>
            {receivedShares.length === 0 ? (
              <p className="sidebar-empty">
                No key-share envelopes received yet.
              </p>
            ) : (
              <ul className="vault-received-list">
                {receivedShares.map((item) => (
                  <li key={item.id} className="vault-share-item">
                    <div className="vault-share-header">
                      <span className="field-hint">
                        Vault <code>{item.vaultId}</code> · from{" "}
                        <strong>{item.from}</strong> ({item.shareIndex}/
                        {item.total}, threshold {item.threshold})
                      </span>
                      <button
                        type="button"
                        className="btn-secondary btn-compact"
                        onClick={() =>
                          void copyText(`recv-${item.id}`, item.share)
                        }
                      >
                        {copiedKey === `recv-${item.id}` ? "Copied" : "Copy"}
                      </button>
                    </div>
                    <code className="vault-share-code">{item.share}</code>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="vault-section">
            <h4>3. Unlock Vault</h4>
            {unlockError && (
              <div className="error-banner" role="alert">
                {unlockError}
              </div>
            )}
            <form
              className="entry-form"
              onSubmit={(e) => void handleUnlockSubmit(e)}
            >
              <div className="field">
                <label htmlFor="vault-unlock-blob">Vault blob</label>
                <textarea
                  id="vault-unlock-blob"
                  className="composer-input vault-mono-box"
                  rows={2}
                  placeholder="Paste Base64 vault blob..."
                  value={unlockBlob}
                  onChange={(e) => setUnlockBlob(e.target.value)}
                  disabled={isUnlocking}
                />
              </div>

              <div className="field">
                <label htmlFor="vault-unlock-shares">
                  Shares (one per line, at least K)
                </label>
                <textarea
                  id="vault-unlock-shares"
                  className="composer-input vault-mono-box"
                  rows={3}
                  placeholder={"1:abcd...\n2:1234..."}
                  value={unlockSharesInput}
                  onChange={(e) => setUnlockSharesInput(e.target.value)}
                  disabled={isUnlocking}
                />
              </div>

              <button
                type="submit"
                className="btn-primary"
                disabled={isUnlocking}
              >
                {isUnlocking ? "Unlocking..." : "Unlock"}
              </button>
            </form>

            {unlockedText !== null && (
              <div className="vault-unlocked-result">
                <span className="field-hint">Decrypted secret:</span>
                <pre className="vault-unlocked-text">{unlockedText}</pre>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
