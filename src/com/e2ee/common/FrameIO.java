package com.e2ee.common;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Binary TCP framing helper: 4-byte big-endian payload length followed by payload.
 * Enforces the 64 KiB payload ceiling to guard against memory exhaustion.
 */
public final class FrameIO {

    public static final int MAX_FRAME_BYTES = 64 * 1024;
    public static final byte FRAME_CONTROL = 0x01;
    public static final byte FRAME_ENVELOPE = 0x02;

    private FrameIO() {
    }

    /**
     * Reads the next length-prefixed frame payload from {@code in}.
     * Returns {@code null} on a clean EOF at a frame boundary.
     *
     * @throws FrameTooLargeException if the declared length exceeds {@link #MAX_FRAME_BYTES}
     * @throws IOException            if the length is non-positive or the stream ends mid-frame
     */
    public static byte[] readFrame(InputStream in) throws IOException {
        int b1 = in.read();
        if (b1 < 0) {
            return null;
        }
        int b2 = in.read();
        int b3 = in.read();
        int b4 = in.read();
        if ((b2 | b3 | b4) < 0) {
            throw new EOFException("Truncated frame length header");
        }

        int length = (b1 << 24) | (b2 << 16) | (b3 << 8) | b4;
        if (length > MAX_FRAME_BYTES) {
            throw new FrameTooLargeException("Frame length exceeds limit: " + length);
        }
        if (length <= 0) {
            throw new IOException("Invalid non-positive frame length: " + length);
        }

        byte[] payload = new byte[length];
        new DataInputStream(in).readFully(payload);
        return payload;
    }

    /**
     * Writes a length-prefixed frame payload to {@code out} and flushes.
     */
    public static void writeFrame(OutputStream out, byte[] payload) throws IOException {
        if (payload == null || payload.length == 0) {
            throw new IllegalArgumentException("Frame payload must be non-empty");
        }
        if (payload.length > MAX_FRAME_BYTES) {
            throw new IllegalArgumentException(
                    "Frame payload exceeds max " + MAX_FRAME_BYTES + " bytes: " + payload.length);
        }
        int len = payload.length;
        out.write((len >>> 24) & 0xFF);
        out.write((len >>> 16) & 0xFF);
        out.write((len >>> 8) & 0xFF);
        out.write(len & 0xFF);
        out.write(payload);
        out.flush();
    }

    /**
     * Marker exception for frames exceeding {@link #MAX_FRAME_BYTES}.
     */
    public static final class FrameTooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        public FrameTooLargeException(String message) {
            super(message);
        }
    }
}
