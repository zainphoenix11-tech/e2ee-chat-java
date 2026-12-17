package com.e2ee.client;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Binary codec, validation, and last-writer-wins (LWW) conflict resolution for encrypted
 * {@code codepad} envelopes (Spec 4.2).
 *
 * <p><b>Conflict-resolution limitation:</b> Uses whole-document last-writer-wins with a monotonic
 * revision counter ({@code rev}) and a deterministic username tie-breaker when revisions match.
 * Simultaneous edits by two peers can overwrite each other rather than merging character-by-character
 * (no CRDT or operational transformation). Code pad state is transient in-memory only and never
 * persisted to disk.
 */
public final class CodePadCodec {

    public static final byte PAYLOAD_VERSION = 1;
    public static final int MAX_CONTENT_LENGTH = 20_000;
    public static final int MAX_UTF8_BYTES = 56 * 1024;
    public static final int DEBOUNCE_MS = 300;
    public static final List<String> ALLOWED_LANGUAGES = List.of(
            "Java", "Python", "JavaScript", "Text");

    public record CodePadState(long rev, String content, String language) {
        public CodePadState {
            if (rev < 0L) {
                throw new IllegalArgumentException("Revision must be non-negative");
            }
            if (content == null || content.length() > MAX_CONTENT_LENGTH) {
                throw new IllegalArgumentException("Invalid codepad content length");
            }
            if (language == null || !ALLOWED_LANGUAGES.contains(language)) {
                throw new IllegalArgumentException("Unsupported codepad language: " + language);
            }
        }
    }

    public record ResolveResult(boolean accepted, CodePadState state) {
    }

    private CodePadCodec() {
    }

    public static CodePadState initialState() {
        return new CodePadState(0L, "", "Text");
    }

    public static byte[] encode(CodePadState state) {
        if (state == null) {
            throw new IllegalArgumentException("CodePadState must not be null");
        }
        byte[] utf8 = state.content().getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_UTF8_BYTES) {
            throw new IllegalArgumentException("CodePad UTF-8 payload exceeds limit");
        }
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(utf8.length + 32);
            DataOutputStream out = new DataOutputStream(baos);
            out.writeByte(PAYLOAD_VERSION);
            out.writeLong(state.rev());
            out.writeUTF(state.language());
            out.writeInt(utf8.length);
            out.write(utf8);
            out.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream failure", e);
        }
    }

    public static CodePadState decodeOrNull(byte[] bytes) {
        if (bytes == null || bytes.length < 16 || bytes.length > MAX_UTF8_BYTES + 64) {
            return null;
        }
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes));
            byte version = in.readByte();
            if (version != PAYLOAD_VERSION) {
                return null;
            }
            long rev = in.readLong();
            if (rev < 0L) {
                return null;
            }
            String language = in.readUTF();
            if (!ALLOWED_LANGUAGES.contains(language)) {
                return null;
            }
            int utf8Len = in.readInt();
            if (utf8Len < 0 || utf8Len > MAX_UTF8_BYTES || utf8Len > in.available()) {
                return null;
            }
            byte[] utf8 = in.readNBytes(utf8Len);
            if (in.available() != 0) {
                return null;
            }
            String content = new String(utf8, StandardCharsets.UTF_8);
            if (content.length() > MAX_CONTENT_LENGTH) {
                return null;
            }
            return new CodePadState(rev, content, language);
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Resolves an incoming remote {@link CodePadState} against local state using last-writer-wins:
     * <ul>
     *   <li>Accepts {@code remote} if {@code remote.rev() > local.rev()}.</li>
     *   <li>If {@code remote.rev() == local.rev()}, accepts {@code remote} only when
     *       {@code remoteUser} sorts lexicographically after {@code localUser} (deterministic tie-break).</li>
     *   <li>Otherwise keeps {@code local}.</li>
     * </ul>
     */
    public static ResolveResult resolve(
            CodePadState local, CodePadState remote, String remoteUser, String localUser) {
        if (remote == null) {
            return new ResolveResult(false, local);
        }
        if (local == null || remote.rev() > local.rev()) {
            return new ResolveResult(true, remote);
        }
        if (remote.rev() == local.rev()) {
            String rUser = remoteUser == null ? "" : remoteUser;
            String lUser = localUser == null ? "" : localUser;
            if (rUser.compareTo(lUser) > 0) {
                return new ResolveResult(true, remote);
            }
        }
        return new ResolveResult(false, local);
    }

    public static long nextLocalRev(long localRev, long lastSeenRemoteRev) {
        return Math.max(localRev, lastSeenRemoteRev) + 1L;
    }

    public static CodePadState applyLocalEdit(
            CodePadState local, long lastSeenRemoteRev, String newContent, String newLanguage) {
        String safeContent = newContent == null ? "" : newContent;
        if (safeContent.length() > MAX_CONTENT_LENGTH) {
            safeContent = safeContent.substring(0, MAX_CONTENT_LENGTH);
        }
        String safeLanguage = (newLanguage != null && ALLOWED_LANGUAGES.contains(newLanguage))
                ? newLanguage
                : (local != null ? local.language() : "Text");
        long baseLocalRev = local != null ? local.rev() : 0L;
        return new CodePadState(
                nextLocalRev(baseLocalRev, lastSeenRemoteRev),
                safeContent,
                safeLanguage);
    }
}
