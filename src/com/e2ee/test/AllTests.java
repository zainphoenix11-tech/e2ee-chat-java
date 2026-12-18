package com.e2ee.test;

/**
 * Entry point for the project test suite.
 */
public final class AllTests {

    private AllTests() {
    }

    public static void main(String[] args) {
        TestRunner runner = new TestRunner();

        runner.run("smoke: Java 17+ runtime and basic TestRunner assertions", () -> {
            int featureVersion = Runtime.version().feature();
            TestRunner.assertTrue(featureVersion >= 17, "Java 17+ required, found " + featureVersion);
            TestRunner.assertEquals(4L, 2L + 2L, "Arithmetic sanity check");
            TestRunner.assertArrayEquals(new byte[] {1, 2, 3}, new byte[] {1, 2, 3}, "Byte array equality");
            TestRunner.assertThrows(IllegalArgumentException.class, () -> {
                throw new IllegalArgumentException("expected");
            }, "Expected exception should be caught");
        });

        PhaseJ1Tests.register(runner);
        PhaseJ2Tests.register(runner);
        PhaseJ3Tests.register(runner);
        PhaseJ4Tests.register(runner);
        PhaseJ5Tests.register(runner);
        PhaseJ6Tests.register(runner);
        PhaseJ7Tests.register(runner);
        PhaseJ8Tests.register(runner);
        PhaseJ9Tests.register(runner);
        PhaseJ10Tests.register(runner);
        PhaseJ11Tests.register(runner);
        PhaseJ12Tests.register(runner);
        PhaseJ13Tests.register(runner);

        int exitCode = runner.finish();
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }
}
