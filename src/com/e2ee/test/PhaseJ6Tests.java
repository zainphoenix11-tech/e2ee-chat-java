package com.e2ee.test;

import com.e2ee.client.E2eeSession;
import com.e2ee.client.EphemeralMessageManager;
import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.ui.CodeDetector;
import com.e2ee.client.ui.CodeMessagePane;
import com.e2ee.client.ui.SyntaxTokenizer;
import com.e2ee.common.Envelope;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;

import javax.swing.SwingUtilities;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

/**
 * Phase J6 tests: self-destructing message expiry &amp; buffer zeroing, signed {@code expiresAt}
 * drop-on-receipt, never-persisted invariant, code block detection, from-scratch syntax tokenizer,
 * and {@link CodeMessagePane} rendering &amp; Copy action.
 */
public final class PhaseJ6Tests {

    private PhaseJ6Tests() {
    }

    public static void register(TestRunner runner) {
        runner.run("J6: ephemeral expiry countdown, removal, and byte[] zeroing",
                PhaseJ6Tests::testEphemeralExpiryAndBufferZeroing);
        runner.run("J6: already-expired envelopes dropped and expiresAt protected by signature",
                PhaseJ6Tests::testAlreadyExpiredDroppedAndExpiresAtSigned);
        runner.run("J6: ephemeral messages are never persisted to encrypted vault",
                PhaseJ6Tests::testEphemeralMessagesNeverPersisted);
        runner.run("J6: CodeDetector handles fenced, unfenced, mixed, and non-code text",
                PhaseJ6Tests::testCodeDetectorFencedUnfencedAndProse);
        runner.run("J6: SyntaxTokenizer tokenizes Java, Python, and JavaScript losslessly",
                PhaseJ6Tests::testSyntaxTokenizerJavaPythonJsAndLossless);
        runner.run("J6: CodeMessagePane renders line numbers, Copy button, and removes expired items",
                PhaseJ6Tests::testCodeMessagePaneRenderingAndEphemeralRemoval);
    }

    private static void testEphemeralExpiryAndBufferZeroing() {
        AtomicLong clock = new AtomicLong(1_700_000_000_000L);
        EphemeralMessageManager manager = new EphemeralMessageManager(clock::get);

        byte[] secretBytes = "Top secret ephemeral message".getBytes(StandardCharsets.UTF_8);
        long expiresAt = clock.get() + EphemeralMessageManager.TimerOption.FIVE_SECONDS.durationMs();
        EphemeralMessageManager.EphemeralEntry entry = manager.addMessage(
                "general", "alice", true, secretBytes, clock.get(), expiresAt, clock.get());

        TestRunner.assertNotNull(entry, "Valid future ephemeral message should be added");
        TestRunner.assertEquals("Top secret ephemeral message", entry.decodeText(),
                "Active entry should decode original text");
        TestRunner.assertEquals("5s", EphemeralMessageManager.formatCountdown(expiresAt, clock.get()),
                "Countdown should show 5s initially");

        // Just before deadline: still active and buffer contains non-zero bytes.
        TestRunner.assertEquals(0, manager.pruneExpired(expiresAt - 1L),
                "Message must not expire before deadline");
        TestRunner.assertEquals(1, manager.getMessages("general").size(),
                "Message must remain in room before deadline");
        TestRunner.assertEquals("1s", EphemeralMessageManager.formatCountdown(expiresAt, expiresAt - 1L),
                "Countdown should show 1s right before expiry");
        TestRunner.assertFalse(allZero(secretBytes), "Buffer should remain non-zero before expiry");

        // At deadline: removed and byte[] zeroed in place.
        TestRunner.assertEquals(1, manager.pruneExpired(expiresAt),
                "Message must expire at deadline");
        TestRunner.assertEquals(0, manager.getMessages("general").size(),
                "Expired message must be removed from manager");
        TestRunner.assertTrue(entry.isWiped(), "Expired entry should be marked wiped");
        TestRunner.assertTrue(allZero(secretBytes), "Underlying byte[] must be zeroed on expiry");
        TestRunner.assertEquals("", entry.decodeText(), "Wiped entry must decode as empty");
    }

    private static void testAlreadyExpiredDroppedAndExpiresAtSigned() throws Exception {
        AtomicLong aliceClock = new AtomicLong(1_700_000_000_000L);
        AtomicLong bobClock = new AtomicLong(1_700_000_000_000L);

        E2eeSession alice = new E2eeSession(
                "alice", "alice", Rsa.generateKeyPair(), Signing.generateKeyPair(), aliceClock::get);
        E2eeSession bob = new E2eeSession(
                "bob", "bob", Rsa.generateKeyPair(), Signing.generateKeyPair(), bobClock::get);

        TestRunner.assertTrue(
                alice.processIncoming(bob.createHello("general")) instanceof E2eeSession.PeerPinned,
                "Alice pins Bob");
        TestRunner.assertTrue(
                bob.processIncoming(alice.createHello("general")) instanceof E2eeSession.PeerPinned,
                "Bob pins Alice");

        long expiredDeadline = bobClock.get() + 5_000L;
        Envelope alreadyExpired = bob.encryptText(
                "general", "expired before arrival", List.of("alice"), expiredDeadline);

        aliceClock.set(expiredDeadline + 1L);
        E2eeSession.IncomingResult expiredResult = alice.processIncoming(alreadyExpired);
        TestRunner.assertTrue(
                expiredResult instanceof E2eeSession.Dropped d && "expired".equals(d.reason()),
                "Already-expired envelope must be dropped with reason 'expired'");

        // Tampering with expiresAt must fail signature verification FIRST.
        long validDeadline = bobClock.get() + 30_000L;
        Envelope validEnv = bob.encryptText(
                "general", "still valid", List.of("alice"), validDeadline);
        Envelope tamperedExpires = new Envelope(
                validEnv.getVersion(),
                validEnv.getType(),
                validEnv.getRoomId(),
                validEnv.getFrom(),
                validEnv.getTs(),
                validDeadline + 60_000L,
                validEnv.getIv(),
                validEnv.getCt(),
                validEnv.getWrappedKeys(),
                validEnv.getSig(),
                validEnv.getPad());
        E2eeSession.IncomingResult tamperedResult = alice.processIncoming(tamperedExpires);
        TestRunner.assertTrue(
                tamperedResult instanceof E2eeSession.Dropped d && "invalid-signature".equals(d.reason()),
                "Tampering with expiresAt must fail ECDSA signature verification first");

        // Unmodified valid ephemeral envelope is decrypted and preserves expiresAt.
        E2eeSession.IncomingResult validResult = alice.processIncoming(validEnv);
        TestRunner.assertTrue(
                validResult instanceof E2eeSession.TextMessage msg
                        && "still valid".equals(msg.text())
                        && msg.expiresAt() == validDeadline,
                "Valid non-expired ephemeral envelope should decrypt with expiresAt intact");
    }

    private static void testEphemeralMessagesNeverPersisted() throws Exception {
        Path tempRoot = Files.createTempDirectory("e2ee-j6-vault-");
        try {
            AccountStorage storage = new AccountStorage("alice", tempRoot);
            KeyPair rsa = Rsa.generateKeyPair();
            KeyPair ecdsa = Signing.generateKeyPair();
            char[] pass = "correct horse battery staple".toCharArray();
            AccountStorage.UnlockedAccount unlocked = storage.initializeNew(pass, rsa, ecdsa);

            AccountStorage.StoredMessage persistent = new AccountStorage.StoredMessage(
                    "alice", "keep me", 1000L, true, 0L);
            AccountStorage.StoredMessage ephemeral = new AccountStorage.StoredMessage(
                    "alice", "never store me", 1001L, true, System.currentTimeMillis() + 30_000L);

            storage.saveRoomHistory(
                    unlocked.vaultKey(), "general", List.of(persistent, ephemeral));
            storage.appendRoomMessage(unlocked.vaultKey(), "general", ephemeral);

            AccountStorage.UnlockedAccount reopened = storage.unlock(pass);
            List<AccountStorage.StoredMessage> restored = reopened.roomHistories().get("general");
            TestRunner.assertNotNull(restored, "Persisted room history should exist");
            TestRunner.assertEquals(1, restored.size(), "Only non-ephemeral message may be persisted");
            TestRunner.assertEquals("keep me", restored.get(0).text(),
                    "Restored message should be the non-ephemeral one");
        } finally {
            deleteRecursively(tempRoot);
        }
    }

    private static void testCodeDetectorFencedUnfencedAndProse() {
        List<CodeDetector.Segment> pyFenced = CodeDetector.detect(
                "```python\ndef hello():\n    return 42\n```");
        TestRunner.assertEquals(1, pyFenced.size(), "Single fenced Python block");
        TestRunner.assertTrue(
                pyFenced.get(0) instanceof CodeDetector.CodeSegment cs
                        && cs.language() == CodeDetector.Language.PYTHON
                        && "def hello():\n    return 42".equals(cs.code()),
                "Fenced Python block language and code should match");

        List<CodeDetector.Segment> mixed = CodeDetector.detect(
                "Check this out:\n```js\nfunction add(a, b) {\n  return a + b;\n}\n```\nDone.");
        TestRunner.assertEquals(3, mixed.size(), "Mixed prose + fenced JS + prose");
        TestRunner.assertTrue(mixed.get(0) instanceof CodeDetector.TextSegment t1
                && "Check this out:".equals(t1.content()), "Leading prose preserved");
        TestRunner.assertTrue(mixed.get(1) instanceof CodeDetector.CodeSegment c1
                && c1.language() == CodeDetector.Language.JAVASCRIPT, "JS fence detected");
        TestRunner.assertTrue(mixed.get(2) instanceof CodeDetector.TextSegment t2
                && "Done.".equals(t2.content()), "Trailing prose preserved");

        String javaUnfenced = "public class Main {\n  int x = 1;\n}";
        List<CodeDetector.Segment> javaDetected = CodeDetector.detect(javaUnfenced);
        TestRunner.assertTrue(
                javaDetected.size() == 1
                        && javaDetected.get(0) instanceof CodeDetector.CodeSegment jc
                        && jc.language() == CodeDetector.Language.JAVA,
                "Unfenced Java class should be detected");

        String pyUnfenced = "def greet(name):\n    return name";
        List<CodeDetector.Segment> pyDetected = CodeDetector.detect(pyUnfenced);
        TestRunner.assertTrue(
                pyDetected.size() == 1
                        && pyDetected.get(0) instanceof CodeDetector.CodeSegment pc
                        && pc.language() == CodeDetector.Language.PYTHON,
                "Unfenced Python function should be detected");

        String jsUnfenced = "import { x } from './m';\nfunction run() { return x; }";
        List<CodeDetector.Segment> jsDetected = CodeDetector.detect(jsUnfenced);
        TestRunner.assertTrue(
                jsDetected.size() == 1
                        && jsDetected.get(0) instanceof CodeDetector.CodeSegment jsc
                        && jsc.language() == CodeDetector.Language.JAVASCRIPT,
                "Unfenced JS code should be detected");

        String htmlLike = "<img onerror=alert(1) src=x>";
        List<CodeDetector.Segment> proseDetected = CodeDetector.detect(htmlLike);
        TestRunner.assertTrue(
                proseDetected.size() == 1
                        && proseDetected.get(0) instanceof CodeDetector.TextSegment ts
                        && htmlLike.equals(ts.content()),
                "HTML-looking text must stay a plain TextSegment");

        String oneLine = "function fake() {}";
        List<CodeDetector.Segment> oneLineDetected = CodeDetector.detect(oneLine);
        TestRunner.assertTrue(
                oneLineDetected.size() == 1
                        && oneLineDetected.get(0) instanceof CodeDetector.TextSegment,
                "Single-line unfenced snippet must stay plain TextSegment");
    }

    private static void testSyntaxTokenizerJavaPythonJsAndLossless() {
        String javaSample = "public class A {\n  // note\n  int n = 42;\n  String s = \"hi\";\n}";
        List<SyntaxTokenizer.Token> javaTokens =
                SyntaxTokenizer.tokenize(javaSample, CodeDetector.Language.JAVA);
        TestRunner.assertEquals(javaSample, joinTokens(javaTokens), "Java tokenization must be lossless");
        TestRunner.assertTrue(
                javaTokens.contains(new SyntaxTokenizer.Token(SyntaxTokenizer.TokenType.KEYWORD, "public")),
                "Java keyword 'public'");
        TestRunner.assertTrue(
                javaTokens.contains(new SyntaxTokenizer.Token(SyntaxTokenizer.TokenType.COMMENT, "// note")),
                "Java line comment");
        TestRunner.assertTrue(
                javaTokens.contains(new SyntaxTokenizer.Token(SyntaxTokenizer.TokenType.NUMBER, "42")),
                "Java numeric literal");
        TestRunner.assertTrue(
                javaTokens.contains(new SyntaxTokenizer.Token(SyntaxTokenizer.TokenType.STRING, "\"hi\"")),
                "Java string literal");

        String pySample = "def fib(n):\n    # base\n    return 'ok' if n == 1 else 0";
        List<SyntaxTokenizer.Token> pyTokens =
                SyntaxTokenizer.tokenize(pySample, CodeDetector.Language.PYTHON);
        TestRunner.assertEquals(pySample, joinTokens(pyTokens), "Python tokenization must be lossless");
        TestRunner.assertTrue(
                pyTokens.contains(new SyntaxTokenizer.Token(SyntaxTokenizer.TokenType.KEYWORD, "def")),
                "Python keyword 'def'");
        TestRunner.assertTrue(
                pyTokens.contains(new SyntaxTokenizer.Token(SyntaxTokenizer.TokenType.COMMENT, "# base")),
                "Python # comment");
        TestRunner.assertTrue(
                pyTokens.contains(new SyntaxTokenizer.Token(SyntaxTokenizer.TokenType.STRING, "'ok'")),
                "Python string literal");

        String jsSample = "const total = 100; /* line1\nline2 */\nfunction go() { return `x`; }";
        List<SyntaxTokenizer.Token> jsTokens =
                SyntaxTokenizer.tokenize(jsSample, CodeDetector.Language.JAVASCRIPT);
        TestRunner.assertEquals(jsSample, joinTokens(jsTokens), "JS tokenization must be lossless");
        TestRunner.assertTrue(
                jsTokens.contains(new SyntaxTokenizer.Token(SyntaxTokenizer.TokenType.KEYWORD, "const")),
                "JS keyword 'const'");
        TestRunner.assertTrue(
                jsTokens.contains(new SyntaxTokenizer.Token(SyntaxTokenizer.TokenType.STRING, "`x`")),
                "JS template string");

        List<List<SyntaxTokenizer.Token>> lines = SyntaxTokenizer.splitLines(jsTokens);
        TestRunner.assertEquals(3, lines.size(), "Multiline block comment splits into 3 lines");
        TestRunner.assertTrue(
                lines.get(1).contains(new SyntaxTokenizer.Token(SyntaxTokenizer.TokenType.COMMENT, "line2 */")),
                "Second line of block comment retains COMMENT token type");
    }

    private static void testCodeMessagePaneRenderingAndEphemeralRemoval() throws Exception {
        AtomicReference<String> copiedCode = new AtomicReference<>();
        long now = 1_700_000_000_000L;
        byte[] ephBytes = "ephemeral secret".getBytes(StandardCharsets.UTF_8);
        EphemeralMessageManager manager = new EphemeralMessageManager(() -> now);
        EphemeralMessageManager.EphemeralEntry ephEntry = manager.addMessage(
                "general", "bob", false, ephBytes, now, now + 5_000L, now);
        TestRunner.assertNotNull(ephEntry, "Ephemeral entry should be active");

        SwingUtilities.invokeAndWait(() -> {
            CodeMessagePane pane = new CodeMessagePane();
            pane.setCopyHandler(copiedCode::set);

            pane.appendChatMessage(
                    now,
                    "alice",
                    false,
                    "Here is a snippet:\n```java\npublic class Demo {\n  int x = 7;\n}\n```");

            TestRunner.assertEquals(1, pane.getCodeBlocks().size(),
                    "Pane should render one CodeBlockPanel");
            CodeMessagePane.CodeBlockPanel card = pane.getCodeBlocks().get(0);
            TestRunner.assertEquals(CodeDetector.Language.JAVA, card.getLanguage(),
                    "Code block language should be Java");
            String renderedCode = card.getCodePane().getText();
            TestRunner.assertTrue(renderedCode.contains(" 1 | public class Demo {"),
                    "Line 1 gutter should be rendered");
            TestRunner.assertTrue(renderedCode.contains(" 2 |   int x = 7;"),
                    "Line 2 gutter should be rendered");

            card.getCopyButton().doClick();
            TestRunner.assertEquals("public class Demo {\n  int x = 7;\n}", copiedCode.get(),
                    "Copy button should copy raw code block text");
            TestRunner.assertEquals("Copied", card.getCopyButton().getText(),
                    "Copy button should briefly show 'Copied'");

            pane.appendEphemeralChatMessage(ephEntry, now);
            TestRunner.assertEquals(2, pane.getTranscriptItemCount(),
                    "Transcript should include normal + ephemeral item");

            int pruned = manager.pruneExpired(now + 5_000L);
            int removedFromUi = pane.removeExpiredEphemeralMessages(now + 5_000L);
            TestRunner.assertEquals(1, pruned, "Manager should prune 1 expired message");
            TestRunner.assertEquals(1, removedFromUi, "CodeMessagePane should remove 1 expired item");
            TestRunner.assertEquals(1, pane.getTranscriptItemCount(),
                    "Only non-ephemeral item should remain in transcript");
            TestRunner.assertTrue(allZero(ephBytes), "Ephemeral byte[] buffer must be zeroed");
        });
    }

    private static String joinTokens(List<SyntaxTokenizer.Token> tokens) {
        StringBuilder sb = new StringBuilder();
        for (SyntaxTokenizer.Token tok : tokens) {
            sb.append(tok.value());
        }
        return sb.toString();
    }

    private static boolean allZero(byte[] bytes) {
        for (byte b : bytes) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private static void deleteRecursively(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        } catch (Exception ignored) {
            // Best-effort temp cleanup.
        }
    }
}
