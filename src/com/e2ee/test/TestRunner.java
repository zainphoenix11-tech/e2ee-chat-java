package com.e2ee.test;

import java.util.Arrays;
import java.util.Objects;

/**
 * Minimal zero-dependency test runner and assertion library.
 * Keeps tests self-contained on the standard JDK without JUnit.
 */
public final class TestRunner {

    @FunctionalInterface
    public interface ThrowingRunnable {
        void run() throws Exception;
    }

    private int passed;
    private int failed;

    public void run(String name, ThrowingRunnable test) {
        try {
            test.run();
            passed++;
            System.out.println("[PASS] " + name);
        } catch (Throwable t) {
            failed++;
            System.err.println("[FAIL] " + name + ": " + t.getMessage());
            t.printStackTrace(System.err);
        }
    }

    public int getPassed() {
        return passed;
    }

    public int getFailed() {
        return failed;
    }

    /**
     * Prints totals and returns 0 when all tests pass, 1 otherwise.
     */
    public int finish() {
        int total = passed + failed;
        System.out.println("Tests run: " + total + ", Passed: " + passed + ", Failed: " + failed);
        return failed == 0 ? 0 : 1;
    }

    public static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    public static void assertFalse(boolean condition, String message) {
        if (condition) {
            throw new AssertionError(message);
        }
    }

    public static void assertNotNull(Object value, String message) {
        if (value == null) {
            throw new AssertionError(message);
        }
    }

    public static void assertEquals(Object expected, Object actual, String message) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(message + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    public static void assertEquals(long expected, long actual, String message) {
        if (expected != actual) {
            throw new AssertionError(message + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    public static void assertArrayEquals(byte[] expected, byte[] actual, String message) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(
                    message + " (expected len=" + (expected == null ? "null" : expected.length)
                            + ", actual len=" + (actual == null ? "null" : actual.length) + ")");
        }
    }

    public static <T extends Throwable> T assertThrows(
            Class<T> expectedType, ThrowingRunnable action, String message) {
        try {
            action.run();
        } catch (Throwable thrown) {
            if (expectedType.isInstance(thrown)) {
                return expectedType.cast(thrown);
            }
            throw new AssertionError(
                    message + " (expected " + expectedType.getName()
                            + ", got " + thrown.getClass().getName() + ")",
                    thrown);
        }
        throw new AssertionError(message + " (expected " + expectedType.getName() + " to be thrown)");
    }

    public static void fail(String message) {
        throw new AssertionError(message);
    }
}
