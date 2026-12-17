package com.e2ee.test;

import com.e2ee.client.E2eeSession;
import com.e2ee.client.FileTransferManager;
import com.e2ee.common.Envelope;
import com.e2ee.common.FileTransferProtocol;
import com.e2ee.common.FrameIO;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Phase J8 tests: encrypted file sharing (Spec 3.2) round trips with out-of-order &amp;
 * duplicate chunks, missing chunk timeout, SHA-256 hash mismatch rejection, path/name
 * sanitization, and 10 MB / file-type limits.
 */
public final class PhaseJ8Tests {

    private PhaseJ8Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J8: encrypted file-chunk E2EE round trip with out-of-order and duplicate chunks",
                PhaseJ8Tests::testEncryptedFileRoundTripOutOfOrderAndDuplicate);
        runner.run("J8: missing chunk never completes and expires after 60 s timeout",
                PhaseJ8Tests::testMissingChunkNeverCompletesAndTimesOut);
        runner.run("J8: SHA-256 hash mismatch rejected and file discarded",
                PhaseJ8Tests::testHashMismatchRejected);
        runner.run("J8: bad file names sanitized and metadata tampering discarded",
                PhaseJ8Tests::testBadNamesSanitizedAndMetadataTamper);
        runner.run("J8: size (10 MB) and allowed file type limits enforced",
                PhaseJ8Tests::testSizeAndTypeLimits);
    }

    private static void testEncryptedFileRoundTripOutOfOrderAndDuplicate() throws Exception {
        E2eeSession alice = new E2eeSession("alice");
        E2eeSession bob = new E2eeSession("bob");
        String dmRoom = Envelope.getDmRoomId("alice", "bob");

        // Exchange signed hello keys.
        bob.processIncoming(alice.createHello(dmRoom));
        alice.processIncoming(bob.createHello(dmRoom));

        // 80 KiB payload -> 3 chunks (32 KiB + 32 KiB + 16 KiB).
        byte[] original = new byte[80 * 1024];
        for (int i = 0; i < original.length; i++) {
            original[i] = (byte) ((i * 31 + 7) & 0xFF);
        }

        FileTransferManager.PreparedTransfer prepared =
                FileTransferManager.prepareOutgoing("AlgorithmNotes.java", original);
        TestRunner.assertEquals(3, prepared.chunks().size(), "80 KiB must split into 3 chunks");

        FileTransferManager bobFiles = new FileTransferManager();

        // Deliver chunks out of order: seq 2, seq 0, duplicate seq 0, then seq 1.
        int[] order = { 2, 0, 0, 1 };
        FileTransferManager.IngestResult finalResult = null;
        for (int step = 0; step < order.length; step++) {
            int seq = order[step];
            Envelope env = alice.encryptFileChunk(dmRoom, "bob", prepared.chunks().get(seq));
            byte[] wirePayload = env.toPayload();
            TestRunner.assertTrue(
                    wirePayload.length <= FrameIO.MAX_FRAME_BYTES,
                    "Encrypted 32 KiB chunk frame must fit within 64 KiB FrameIO ceiling");

            // Simulate fresh transmission per delivery so replay cache doesn't drop test duplicate.
            Envelope parsed = Envelope.fromPayload(wirePayload);
            E2eeSession.IncomingResult res = bob.processIncoming(parsed);
            TestRunner.assertTrue(
                    res instanceof E2eeSession.FileChunkMessage,
                    "Bob must decrypt valid file-chunk envelope");
            E2eeSession.FileChunkMessage fc = (E2eeSession.FileChunkMessage) res;
            FileTransferManager.IngestResult ingest =
                    bobFiles.ingestChunk(fc.roomId(), fc.from(), fc.chunk());

            if (step == 0 || step == 1) {
                TestRunner.assertEquals(FileTransferManager.IngestStatus.PROGRESS, ingest.status(),
                        "Partial chunks must report PROGRESS");
            } else if (step == 2) {
                TestRunner.assertEquals(FileTransferManager.IngestStatus.DUPLICATE, ingest.status(),
                        "Repeated seq must report DUPLICATE");
            } else {
                finalResult = ingest;
            }
        }

        TestRunner.assertNotNull(finalResult, "Final chunk must produce a result");
        TestRunner.assertEquals(FileTransferManager.IngestStatus.COMPLETE, finalResult.status(),
                "All chunks received must complete transfer");
        TestRunner.assertEquals("AlgorithmNotes.java", finalResult.fileName(), "File name matches");
        TestRunner.assertArrayEquals(original, finalResult.fileBytes(),
                "Reassembled bytes must match original byte-for-byte");
        TestRunner.assertEquals(0, bobFiles.getActiveTransferCount(),
                "Completed transfer must be removed from active map");

        // Group room file-chunk must be rejected.
        TestRunner.assertThrows(IllegalArgumentException.class,
                () -> alice.encryptFileChunk("general", "bob", prepared.chunks().get(0)),
                "file-chunk encryption outside dm: room must fail");
    }

    private static void testMissingChunkNeverCompletesAndTimesOut() {
        AtomicLong clock = new AtomicLong(1_000_000L);
        FileTransferManager manager =
                new FileTransferManager(FileTransferProtocol.TRANSFER_TIMEOUT_MS, clock::get);

        byte[] data = new byte[40 * 1024]; // 2 chunks
        FileTransferManager.PreparedTransfer prepared =
                FileTransferManager.prepareOutgoing("diagram.png", data);
        TestRunner.assertEquals(2, prepared.chunks().size(), "40 KiB splits into 2 chunks");

        // Deliver only chunk 0 (chunk 1 missing).
        FileTransferManager.IngestResult r0 =
                manager.ingestChunk("dm:alice:bob", "alice", prepared.chunks().get(0));
        TestRunner.assertEquals(FileTransferManager.IngestStatus.PROGRESS, r0.status(),
                "Only chunk 0 delivered -> PROGRESS");
        TestRunner.assertEquals(1, manager.getActiveTransferCount(), "Transfer active");

        // At 59.999 s, still not expired.
        clock.addAndGet(59_999L);
        TestRunner.assertTrue(manager.pruneExpired().isEmpty(), "Not expired before 60 s");
        TestRunner.assertEquals(1, manager.getActiveTransferCount(), "Transfer still pending");

        // At 60.000 s, incomplete transfer expires and is discarded.
        clock.addAndGet(1L);
        List<FileTransferManager.ExpiredTransfer> expired = manager.pruneExpired();
        TestRunner.assertEquals(1, expired.size(), "Incomplete transfer must expire at 60 s");
        TestRunner.assertEquals("diagram.png", expired.get(0).fileName(), "Expired filename matches");
        TestRunner.assertEquals(0, manager.getActiveTransferCount(), "Expired transfer removed");
    }

    private static void testHashMismatchRejected() {
        byte[] data = "hello encrypted file sharing".getBytes(StandardCharsets.UTF_8);
        FileTransferManager.PreparedTransfer prepared =
                FileTransferManager.prepareOutgoing("notes.txt", data);
        FileTransferProtocol.FileChunk validChunk = prepared.chunks().get(0);

        String wrongHash = "0".repeat(64);
        FileTransferProtocol.FileChunk badHashChunk = new FileTransferProtocol.FileChunk(
                validChunk.fileId(),
                validChunk.fileName(),
                validChunk.seq(),
                validChunk.total(),
                wrongHash,
                validChunk.data());

        FileTransferManager manager = new FileTransferManager();
        FileTransferManager.IngestResult res =
                manager.ingestChunk("dm:alice:bob", "alice", badHashChunk);
        TestRunner.assertEquals(FileTransferManager.IngestStatus.HASH_MISMATCH, res.status(),
                "SHA-256 mismatch must be rejected");
        TestRunner.assertTrue(res.fileBytes() == null,
                "Tampered file bytes must not be returned");
        TestRunner.assertEquals(FileTransferManager.CORRUPTED_MESSAGE, res.message(),
                "Corruption notice must match");
    }

    private static void testBadNamesSanitizedAndMetadataTamper() {
        TestRunner.assertEquals(
                "passwd.txt",
                FileTransferProtocol.sanitizeFileName("../../etc/passwd.txt"),
                "POSIX traversal stripped");
        TestRunner.assertEquals(
                "Main.java",
                FileTransferProtocol.sanitizeFileName("C:\\Users\\mallory\\..\\Main.java"),
                "Windows traversal stripped");
        TestRunner.assertEquals(
                "clean.pdf",
                FileTransferProtocol.sanitizeFileName("cl\u202Eea\u0007n<>:\"|?*.pdf"),
                "Control, bidi override, and illegal chars stripped");
        TestRunner.assertEquals("", FileTransferProtocol.sanitizeFileName(".."), ".. rejected");
        TestRunner.assertEquals("", FileTransferProtocol.sanitizeFileName(".png"), "Hidden dotfile rejected");

        String longName = "a".repeat(130) + ".java";
        String sanitizedLong = FileTransferProtocol.sanitizeFileName(longName);
        TestRunner.assertTrue(sanitizedLong.length() <= FileTransferProtocol.MAX_FILE_NAME_LENGTH,
                "Truncated filename <= 100 chars");
        TestRunner.assertTrue(sanitizedLong.endsWith(".java"), "Extension preserved after truncation");

        // Changing filename between chunk 0 and chunk 1 discards transfer.
        byte[] twoChunks = new byte[FileTransferProtocol.CHUNK_SIZE_BYTES + 100];
        FileTransferManager.PreparedTransfer prepared =
                FileTransferManager.prepareOutgoing("first.txt", twoChunks);
        FileTransferManager manager = new FileTransferManager();
        FileTransferManager.IngestResult r0 =
                manager.ingestChunk("dm:alice:bob", "alice", prepared.chunks().get(0));
        TestRunner.assertEquals(FileTransferManager.IngestStatus.PROGRESS, r0.status(), "Chunk 0 accepted");

        FileTransferProtocol.FileChunk c1 = prepared.chunks().get(1);
        FileTransferProtocol.FileChunk tamperedMeta = new FileTransferProtocol.FileChunk(
                c1.fileId(), "second.txt", c1.seq(), c1.total(), c1.sha256(), c1.data());
        FileTransferManager.IngestResult r1 =
                manager.ingestChunk("dm:alice:bob", "alice", tamperedMeta);
        TestRunner.assertEquals(FileTransferManager.IngestStatus.DISCARDED, r1.status(),
                "Metadata mismatch between chunks must discard transfer");
    }

    private static void testSizeAndTypeLimits() {
        // 0 bytes rejected
        TestRunner.assertFalse(
                FileTransferProtocol.validateFileMetadata("empty.txt", 0L).valid(),
                "0-byte file rejected");
        // 10 MB + 1 rejected
        TestRunner.assertFalse(
                FileTransferProtocol.validateFileMetadata(
                        "huge.pdf", FileTransferProtocol.MAX_FILE_BYTES + 1L).valid(),
                "File > 10 MB rejected");
        // Exact 10 MB accepted
        TestRunner.assertTrue(
                FileTransferProtocol.validateFileMetadata(
                        "max.pdf", FileTransferProtocol.MAX_FILE_BYTES).valid(),
                "Exact 10 MB file accepted");

        // Allowed extensions
        for (String ext : List.of("png", "jpg", "gif", "webp", "pdf", "java", "py", "txt")) {
            TestRunner.assertTrue(
                    FileTransferProtocol.validateFileMetadata("sample." + ext, 1024L).valid(),
                    "Allowed extension ." + ext + " must pass");
        }

        // Disallowed extensions
        for (String ext : List.of("exe", "bat", "sh", "html", "svg", "zip", "jar", "js")) {
            TestRunner.assertFalse(
                    FileTransferProtocol.validateFileMetadata("danger." + ext, 1024L).valid(),
                    "Disallowed extension ." + ext + " must fail");
        }
        TestRunner.assertFalse(
                FileTransferProtocol.validateFileMetadata("noext", 1024L).valid(),
                "Missing extension must fail");
    }
}
