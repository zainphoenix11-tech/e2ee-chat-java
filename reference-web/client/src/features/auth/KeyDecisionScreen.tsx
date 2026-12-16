import type { PendingKeyDecision } from "./accountSession.ts";

interface KeyDecisionScreenProps {
  decision: PendingKeyDecision;
  isBusy: boolean;
  errorBanner: string | null;
  onConfirm: () => Promise<void>;
  onLogout: () => Promise<void>;
}

export function KeyDecisionScreen({
  decision,
  isBusy,
  errorBanner,
  onConfirm,
  onLogout,
}: KeyDecisionScreenProps) {
  const isNewDevice = decision.kind === "new-device";

  return (
    <main className="app-shell">
      <section className="entry-card">
        <div className="entry-header">
          <h1>
            {isNewDevice ? "New Device Key Setup" : "Account Keys Replaced"}
          </h1>
          <p className="entry-subtitle">
            Signed in as <code>@{decision.username}</code>
          </p>
        </div>

        {errorBanner && (
          <div className="error-banner" role="alert">
            {errorBanner}
          </div>
        )}

        <div className="warning-banner" role="alert">
          {isNewDevice
            ? "This device has no keys for this account. Continuing creates new keys and replaces the old ones. Your contacts will see a key-change warning and must accept it."
            : "Your account keys were replaced from another device."}
        </div>

        <div className="decision-actions">
          <button
            type="button"
            className="btn-primary"
            disabled={isBusy}
            onClick={() => void onConfirm()}
          >
            {isBusy
              ? isNewDevice
                ? "Creating your keys..."
                : "Updating server keys..."
              : isNewDevice
                ? "Create new keys & continue"
                : "Replace them with this device's keys"}
          </button>

          <button
            type="button"
            className="btn-secondary"
            disabled={isBusy}
            onClick={() => void onLogout()}
          >
            Log out
          </button>
        </div>
      </section>
    </main>
  );
}
