import { useState, type FormEvent } from "react";
import {
  canonicalizeUsername,
  evaluatePasswordStrength,
  isValidAccountUsername,
  MIN_PASSWORD_LENGTH,
} from "./accountSession.ts";

export type AuthMode = "login" | "register";

interface AuthScreenProps {
  mode: AuthMode;
  onModeChange: (mode: AuthMode) => void;
  isBusy: boolean;
  busyMessage: string | null;
  errorBanner: string | null;
  onLogin: (username: string, password: string) => Promise<void>;
  onRegister: (
    username: string,
    password: string,
    passwordConfirm: string,
  ) => Promise<void>;
}

export function AuthScreen({
  mode,
  onModeChange,
  isBusy,
  busyMessage,
  errorBanner,
  onLogin,
  onRegister,
}: AuthScreenProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [passwordConfirm, setPasswordConfirm] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);

  const canonicalPreview = canonicalizeUsername(username);
  const strength = evaluatePasswordStrength(password);
  const displayError = localError ?? errorBanner;

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setLocalError(null);

    if (mode === "login") {
      await onLogin(username, password);
      return;
    }

    if (!isValidAccountUsername(username)) {
      setLocalError(
        "Username must be 3-32 characters using ASCII letters, digits, or underscores.",
      );
      return;
    }
    if (password.length < MIN_PASSWORD_LENGTH) {
      setLocalError(
        `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`,
      );
      return;
    }
    if (password !== passwordConfirm) {
      setLocalError("Passwords do not match.");
      return;
    }

    await onRegister(username, password, passwordConfirm);
  }

  return (
    <main className="app-shell">
      <section className="entry-card">
        <div className="entry-header">
          <h1>Blind Relay Chat</h1>
          <p className="entry-subtitle">
            End-to-End Encrypted Accounts (Zero-Knowledge Blind Passwords &amp;
            Local Vault)
          </p>
        </div>

        <div className="auth-tabs" role="tablist" aria-label="Account mode">
          <button
            type="button"
            role="tab"
            aria-selected={mode === "login"}
            className={`auth-tab ${mode === "login" ? "active" : ""}`}
            disabled={isBusy}
            onClick={() => {
              setLocalError(null);
              onModeChange("login");
            }}
          >
            Log in
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "register"}
            className={`auth-tab ${mode === "register" ? "active" : ""}`}
            disabled={isBusy}
            onClick={() => {
              setLocalError(null);
              onModeChange("register");
            }}
          >
            Register
          </button>
        </div>

        {displayError && (
          <div className="error-banner" role="alert">
            {displayError}
          </div>
        )}

        <form className="entry-form" onSubmit={(e) => void handleSubmit(e)}>
          <div className="field">
            <label htmlFor="auth-username">Username</label>
            <input
              id="auth-username"
              type="text"
              placeholder="e.g. alice"
              autoComplete="username"
              maxLength={32}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              disabled={isBusy}
              autoFocus
              required
            />
            {mode === "register" && canonicalPreview.length > 0 && (
              <span className="field-hint">
                Canonical account name: <code>{canonicalPreview}</code>
              </span>
            )}
          </div>

          <div className="field">
            <label htmlFor="auth-password">Password</label>
            <input
              id="auth-password"
              type="password"
              placeholder={
                mode === "register"
                  ? "At least 10 characters"
                  : "Enter your password"
              }
              autoComplete={
                mode === "register" ? "new-password" : "current-password"
              }
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={isBusy}
              required
            />
            {mode === "register" && password.length > 0 && (
              <span
                className={`field-hint strength-${strength.label.toLowerCase().replace(/\s+/g, "-")}`}
              >
                Strength: <strong>{strength.label}</strong> — {strength.hint}
              </span>
            )}
          </div>

          {mode === "register" && (
            <>
              <div className="field">
                <label htmlFor="auth-password-confirm">Confirm password</label>
                <input
                  id="auth-password-confirm"
                  type="password"
                  placeholder="Re-enter your password"
                  autoComplete="new-password"
                  value={passwordConfirm}
                  onChange={(e) => setPasswordConfirm(e.target.value)}
                  disabled={isBusy}
                  required
                />
              </div>

              <div className="warning-banner" role="note">
                If you forget your password, your keys and chat history cannot be
                recovered by anyone, including the server.
              </div>
            </>
          )}

          <button
            className="btn-primary"
            type="submit"
            disabled={
              isBusy ||
              !username.trim() ||
              !password ||
              (mode === "register" && !passwordConfirm)
            }
          >
            {isBusy
              ? (busyMessage ?? "Working...")
              : mode === "register"
                ? "Create account"
                : "Log in"}
          </button>
        </form>
      </section>
    </main>
  );
}
