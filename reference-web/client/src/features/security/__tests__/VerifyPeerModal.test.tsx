import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SafetyFingerprint } from "../../../crypto/index.ts";
import { VerifyPeerModal } from "../VerifyPeerModal.tsx";

const OLD_FP: SafetyFingerprint = {
  hex: "1111222233334444",
  groups: ["1111", "2222", "3333", "4444"],
  colors: ["#111111", "#222222", "#333333", "#444444", "#555555", "#666666"],
  emoji: ["🔒", "🔑", "🛡️", "🌊", "🌲", "⭐"],
};

const NEW_FP: SafetyFingerprint = {
  hex: "AAAABBBBCCCCDDDD",
  groups: ["AAAA", "BBBB", "CCCC", "DDDD"],
  colors: ["#aaaaaa", "#bbbbbb", "#cccccc", "#dddddd", "#eeeeee", "#ffffff"],
  emoji: ["🔥", "⚡", "🎯", "🚀", "💎", "🧭"],
};

describe("features/security/VerifyPeerModal", () => {
  it("renders old and new fingerprints side by side with decision buttons for a changed peer", () => {
    const html = renderToStaticMarkup(
      <VerifyPeerModal
        peerName="bob"
        fingerprint={OLD_FP}
        pendingFingerprint={NEW_FP}
        isVerified={false}
        isBlocked={true}
        keyChangeReason="key-changed"
        onMarkVerified={vi.fn()}
        onAcceptNewKey={vi.fn()}
        onKeepOldKey={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    expect(html).toContain("Verify bob");
    expect(html).toContain("Fingerprint you trusted before");
    expect(html).toContain("Fingerprint of the new keys");
    expect(html).toContain("1111");
    expect(html).toContain("AAAA");
    expect(html).toContain("Accept new key");
    expect(html).toContain("Keep old key");
  });

  it("renders directory mismatch explanation when keys differ from server directory", () => {
    const html = renderToStaticMarkup(
      <VerifyPeerModal
        peerName="carol"
        fingerprint={OLD_FP}
        pendingFingerprint={NEW_FP}
        isVerified={false}
        isBlocked={true}
        keyChangeReason="directory-mismatch"
        onMarkVerified={vi.fn()}
        onAcceptNewKey={vi.fn()}
        onKeepOldKey={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    expect(html).toContain(
      "The keys carol sent do not match the keys the server has registered for carol.",
    );
    expect(html).toContain("Fingerprint you trusted before");
    expect(html).toContain("Fingerprint of the new keys");
  });
});
