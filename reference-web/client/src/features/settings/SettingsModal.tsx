import { useState, type FormEvent } from "react";
import { MIN_DURESS_PASSWORD_LENGTH } from "../../crypto/index.ts";

export interface SettingsModalProps {
  username: string;
  onSaveDuressPassword: (
    currentPassword: string,
    duressPassword: string,
    duressPasswordConfirm: string,
  ) => Promise<void>;
  onClose: () => void;
}

/**
 * Account settings modal reachable from the logged-in header.
 * Allows configuring a local duress password after verifying the user's normal
 * password against the encrypted vault on this device.
 */
export function SettingsModal({
  username,
  onSaveDuressPassword,
  onClose,
}: SettingsModalProps) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [duressPassword, setDuressPassword] = useState("");
  const [duressConfirm, setDuressConfirm] = useState("");
  const [isSaving, setIsSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);

    if (!currentPassword) {
      setErrorMsg("Enter your current normal password first.");
      return;
    }
    if (duressPassword.length < MIN_DURESS_PASSWORD_LENGTH) {
      setErrorMsg(
        `Duress password must be at least ${MIN_DURESS_PASSWORD_LENGTH} characters.`,
      );
      return;
    }
    if (duressPassword === currentPassword) {
      setErrorMsg("Duress password must differ from your normal password.");
      return;
    }
    if (duressPassword !== duressConfirm) {
      setErrorMsg("Duress passwords do not match.");
      return;
    }

    setIsSaving(true);
    try {
      await onSaveDuressPassword(currentPassword, duressPassword, duressConfirm);
      setCurrentPassword("");
      setDuressPassword("");
      setDuressConfirm("");
      setSuccessMsg("Duress password saved for this device.");
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Failed to save duress password.",
      );
    } finally {
      setIsSaving(false);
    }
  }

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="settings-modal-title"
    >
      <div className="verify-modal settings-modal">
        <div className="verify-modal-header">
          <div>
            <h3 id="settings-modal-title">Settings (@{username})</h3>
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={onClose}
            aria-label="Close settings"
          >
            Close
          </button>
        </div>

        <p className="verify-instructions">
          Configure a local duress password (minimum {MIN_DURESS_PASSWORD_LENGTH}{" "}
          characters, different from your normal password). Entering it at login
          wipes only this device&apos;s local storage and opens an offline decoy
          view without contacting the server.
        </p>

        {errorMsg && (
          <div className="error-banner" role="alert">
            {errorMsg}
          </div>
        )}

        {successMsg && (
          <div className="success-banner" role="status">
            {successMsg}
          </div>
        )}

        <form className="entry-form" onSubmit={(e) => void handleSubmit(e)}>
          <div className="field">
            <label htmlFor="settings-current-pw">Normal password</label>
            <input
              id="settings-current-pw"
              type="password"
              autoComplete="current-password"
              placeholder="Verify your normal password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              disabled={isSaving}
              required
            />
          </div>

          <div className="field">
            <label htmlFor="settings-duress-pw">Duress password</label>
            <input
              id="settings-duress-pw"
              type="password"
              autoComplete="new-password"
              placeholder={`At least ${MIN_DURESS_PASSWORD_LENGTH} characters`}
              value={duressPassword}
              onChange={(e) => setDuressPassword(e.target.value)}
              disabled={isSaving}
              required
            />
          </div>

          <div className="field">
            <label htmlFor="settings-duress-confirm">
              Confirm duress password
            </label>
            <input
              id="settings-duress-confirm"
              type="password"
              autoComplete="new-password"
              placeholder="Re-enter duress password"
              value={duressConfirm}
              onChange={(e) => setDuressConfirm(e.target.value)}
              disabled={isSaving}
              required
            />
          </div>

          <div className="verify-modal-actions">
            <button
              type="submit"
              className="btn-primary"
              disabled={
                isSaving ||
                !currentPassword ||
                !duressPassword ||
                !duressConfirm
              }
            >
              {isSaving ? "Saving..." : "Save duress password"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
