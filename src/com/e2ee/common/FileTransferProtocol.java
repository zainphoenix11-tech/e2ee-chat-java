package com.e2ee.common;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Binary wire codec and metadata validation for encrypted {@code file-chunk} payloads (Spec 3.2).
 *
 * <p>Uses {@link DataOutputStream}/{@link DataInputStream} (no JSON) with raw chunk bytes so a
 * 32 KiB chunk plus envelope headers and RSA-OAEP wrapped key fits comfortably within the 64 KiB
 * {@link FrameIO#MAX_FRAME_BYTES} ceiling.
 */
public final class FileTransferProtocol {

    public static final byte PAYLOAD_VERSION = 1;
    public static final int CHUNK_SIZE_BYTES = 32 * 1024;
    public static final int MAX_FILE_BYTES = 10 * 1024 * 1024;
    public static final int MAX_CHUNKS = MAX_FILE_BYTES / CHUNK_SIZE_BYTES;
    public static final int MAX_FILE_NAME_LENGTH = 100;
    public static final int MAX_FILE_ID_LENGTH = 64;
    public static final long TRANSFER_TIMEOUT_MS = 60_000L;

    public static final Set<String> ALLOWED_EXTENSIONS = Set.of(
            "png", "jpg", "jpeg", "gif", "webp", "pdf", "java", "py", "txt");

    public static final Set<String> IMAGE_EXTENSIONS = Set.of(
            "png", "jpg", "jpeg", "gif", "webp");

    private static final Pattern FILE_ID_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");
    private static final Pattern SHA256_HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]{64}$");

    /**
     * One validated file chunk with per-chunk metadata carried inside an encrypted {@code file-chunk}
     * envelope.
     */
    public record FileChunk(
            String fileId,
            String fileName,
            int seq,
            int total,
            String sha256,
            byte[] data) {

        public FileChunk {
            if (!isValidFileId(fileId)) {
                throw new IllegalArgumentException("Invalid fileId");
            }
            fileName = sanitizeFileName(fileName);
            if (fileName.isEmpty() || !isAllowedExtension(fileName)) {
                throw new IllegalArgumentException("Invalid or disallowed file name");
            }
            if (total < 1 || total > MAX_CHUNKS) {
                throw new IllegalArgumentException("Invalid chunk total: " + total);
            }
            if (seq < 0 || seq >= total) {
                throw new IllegalArgumentException("Invalid chunk sequence: " + seq);
            }
            if (sha256 == null || !SHA256_HEX_PATTERN.matcher(sha256).matches()) {
                throw new IllegalArgumentException("Invalid SHA-256 hex digest");
            }
            sha256 = sha256.toLowerCase(Locale.ROOT);
            if (data == null || data.length == 0 || data.length > CHUNK_SIZE_BYTES) {
                throw new IllegalArgumentException("Invalid chunk byte length");
            }
            data = data.clone();
        }

        @Override
        public byte[] data() {
            return data.clone();
        }
    }

    /**
     * Result of validating a candidate file before chunking or saving.
     */
    public record FileValidation(boolean valid, String fileName, String extension, boolean isImage, String error) {
        public static FileValidation ok(String fileName, String extension, boolean isImage) {
            return new FileValidation(true, fileName, extension, isImage, null);
        }

        public static FileValidation fail(String error) {
            return new FileValidation(false, "", "", false, error);
        }
    }

    private FileTransferProtocol() {
    }

    /**
     * Strips any directory traversal segments ({@code /} or {@code \}), control/bidi/Windows-illegal
     * characters, and truncates long stems to {@value #MAX_FILE_NAME_LENGTH} characters while
     * preserving the extension.
     */
    public static String sanitizeFileName(String rawName) {
        if (rawName == null) {
            return "";
        }
        String[] segments = rawName.split("[/\\\\]+");
        String base = "";
        for (int i = segments.length - 1; i >= 0; i--) {
            String cleaned = stripUnsafeChars(segments[i]).trim();
            while (cleaned.endsWith(".") || cleaned.endsWith(" ")) {
                cleaned = cleaned.substring(0, cleaned.length() - 1);
            }
            if (!cleaned.isEmpty()) {
                base = cleaned;
                break;
            }
        }
        if (base.isEmpty() || ".".equals(base) || "..".equals(base) || base.startsWith(".")) {
            return "";
        }
        if (base.length() > MAX_FILE_NAME_LENGTH) {
            int lastDot = base.lastIndexOf('.');
            if (lastDot > 0 && base.length() - lastDot <= 16) {
                String ext = base.substring(lastDot);
                int stemMax = MAX_FILE_NAME_LENGTH - ext.length();
                if (stemMax > 0) {
                    base = base.substring(0, stemMax) + ext;
                } else {
                    base = base.substring(0, MAX_FILE_NAME_LENGTH);
                }
            } else {
                base = base.substring(0, MAX_FILE_NAME_LENGTH);
            }
        }
        return base;
    }

    private static String stripUnsafeChars(String value) {
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x1F || c == 0x7F
                    || (c >= 0x202A && c <= 0x202E)
                    || (c >= 0x2066 && c <= 0x2069)
                    || c == '<' || c == '>' || c == ':' || c == '"'
                    || c == '|' || c == '?' || c == '*') {
                continue;
            }
            out.append(c);
        }
        return out.toString();
    }

    public static String extractLowerExtension(String fileName) {
        if (fileName == null) {
            return "";
        }
        int dot = fileName.lastIndexOf('.');
        if (dot <= 0 || dot == fileName.length() - 1) {
            return "";
        }
        return fileName.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    public static boolean isAllowedExtension(String fileName) {
        return ALLOWED_EXTENSIONS.contains(extractLowerExtension(fileName));
    }

    public static boolean isImageFileName(String fileName) {
        return IMAGE_EXTENSIONS.contains(extractLowerExtension(fileName));
    }

    public static boolean isValidFileId(String fileId) {
        return fileId != null && FILE_ID_PATTERN.matcher(fileId).matches();
    }

    public static FileValidation validateFileMetadata(String rawName, long sizeBytes) {
        String sanitized = sanitizeFileName(rawName);
        if (sanitized.isEmpty()) {
            return FileValidation.fail("Invalid file name.");
        }
        if (sizeBytes <= 0L) {
            return FileValidation.fail("File is empty (0 bytes) and cannot be sent.");
        }
        if (sizeBytes > MAX_FILE_BYTES) {
            return FileValidation.fail("File exceeds the 10 MB maximum size limit.");
        }
        String ext = extractLowerExtension(sanitized);
        if (!ALLOWED_EXTENSIONS.contains(ext)) {
            return FileValidation.fail(
                    "Unsupported file type. Allowed: png, jpg, gif, webp, pdf, java, py, txt.");
        }
        return FileValidation.ok(sanitized, ext, IMAGE_EXTENSIONS.contains(ext));
    }

    public static byte[] encodeChunk(FileChunk chunk) {
        if (chunk == null) {
            throw new IllegalArgumentException("FileChunk must not be null");
        }
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(chunk.data().length + 160);
            DataOutputStream out = new DataOutputStream(baos);
            out.writeByte(PAYLOAD_VERSION);
            out.writeUTF(chunk.fileId());
            out.writeUTF(chunk.fileName());
            out.writeInt(chunk.seq());
            out.writeInt(chunk.total());
            out.writeUTF(chunk.sha256());
            byte[] data = chunk.data();
            out.writeInt(data.length);
            out.write(data);
            out.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream failure", e);
        }
    }

    public static FileChunk decodeChunk(byte[] payload) throws IOException {
        if (payload == null || payload.length < 16) {
            throw new IOException("Malformed file chunk payload");
        }
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload));
        byte version = in.readByte();
        if (version != PAYLOAD_VERSION) {
            throw new IOException("Unsupported file chunk version: " + version);
        }
        String fileId = in.readUTF();
        if (!isValidFileId(fileId)) {
            throw new IOException("Invalid fileId");
        }
        String rawFileName = in.readUTF();
        String sanitized = sanitizeFileName(rawFileName);
        if (sanitized.isEmpty() || !isAllowedExtension(sanitized)) {
            throw new IOException("Disallowed or invalid file name");
        }
        int seq = in.readInt();
        int total = in.readInt();
        if (total < 1 || total > MAX_CHUNKS) {
            throw new IOException("File chunk total out of bounds: " + total);
        }
        if (seq < 0 || seq >= total) {
            throw new IOException("File chunk sequence out of bounds: " + seq);
        }
        String sha256 = in.readUTF();
        if (!SHA256_HEX_PATTERN.matcher(sha256).matches()) {
            throw new IOException("Invalid SHA-256 digest");
        }
        int dataLen = in.readInt();
        if (dataLen <= 0 || dataLen > CHUNK_SIZE_BYTES || dataLen > in.available()) {
            throw new IOException("Invalid file chunk data length: " + dataLen);
        }
        byte[] data = in.readNBytes(dataLen);
        if (in.available() != 0) {
            throw new IOException("Trailing bytes in file chunk payload");
        }
        return new FileChunk(fileId, sanitized, seq, total, sha256, data);
    }

    public static String sha256Hex(byte[] data) {
        byte[] digest = sha256Bytes(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    public static byte[] sha256Bytes(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static byte[] hexToBytes(String hex) {
        if (hex == null || (hex.length() % 2) != 0) {
            throw new IllegalArgumentException("Invalid hex string");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex digit");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static String formatSize(long bytes) {
        if (bytes < 1024L) {
            return bytes + " B";
        }
        if (bytes < 1024L * 1024L) {
            return String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0);
        }
        return String.format(Locale.ROOT, "%.2f MB", bytes / (1024.0 * 1024.0));
    }
}
