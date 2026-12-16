import { useState, type FormEvent } from "react";
import { validateGroupRoomId } from "./accountSession.ts";

interface RoomSelectScreenProps {
  username: string;
  knownRoomIds: string[];
  errorBanner: string | null;
  isJoining: boolean;
  onJoinRoom: (roomId: string) => Promise<void>;
  onLogout: () => Promise<void>;
}

export function RoomSelectScreen({
  username,
  knownRoomIds,
  errorBanner,
  isJoining,
  onJoinRoom,
  onLogout,
}: RoomSelectScreenProps) {
  const [roomInput, setRoomInput] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);

  const displayError = localError ?? errorBanner;

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const validationError = validateGroupRoomId(roomInput);
    if (validationError) {
      setLocalError(validationError);
      return;
    }
    setLocalError(null);
    await onJoinRoom(roomInput.trim());
  }

  return (
    <main className="app-shell">
      <section className="entry-card">
        <div className="room-screen-header">
          <div>
            <h1>Join a Room</h1>
            <p className="entry-subtitle">
              Signed in as <strong className="account-badge">@{username}</strong>
            </p>
          </div>
          <button
            type="button"
            className="btn-secondary"
            disabled={isJoining}
            onClick={() => void onLogout()}
          >
            Log out
          </button>
        </div>

        {displayError && (
          <div className="error-banner" role="alert">
            {displayError}
          </div>
        )}

        <form className="entry-form" onSubmit={(e) => void handleSubmit(e)}>
          <div className="field">
            <label htmlFor="roomId">Group room name</label>
            <input
              id="roomId"
              type="text"
              placeholder="e.g. room-1"
              maxLength={64}
              value={roomInput}
              onChange={(e) => {
                setLocalError(null);
                setRoomInput(e.target.value);
              }}
              disabled={isJoining}
              autoFocus
              required
            />
            <span className="field-hint">
              Up to 6 members per group room. Names starting with{" "}
              <code>dm:</code> are reserved.
            </span>
          </div>

          <button
            className="btn-primary"
            type="submit"
            disabled={!roomInput.trim() || isJoining}
          >
            {isJoining ? "Joining room..." : "Join room"}
          </button>
        </form>

        {knownRoomIds.length > 0 && (
          <div className="saved-rooms">
            <span className="field-hint">Rooms with saved local history:</span>
            <div className="saved-room-chips">
              {knownRoomIds.map((roomId) => (
                <button
                  key={roomId}
                  type="button"
                  className="btn-secondary"
                  disabled={isJoining}
                  onClick={() => {
                    setLocalError(null);
                    void onJoinRoom(roomId);
                  }}
                >
                  {roomId}
                </button>
              ))}
            </div>
          </div>
        )}
      </section>
    </main>
  );
}
