package com.phishnet.plugin;

import com.phishnet.metrics.PhishNetMetrics;
import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;
import com.phishnet.plugin.testplugins.KeywordTestPlugin;
import com.phishnet.plugin.testplugins.PluginJars;
import com.phishnet.plugin.testplugins.SlowTestPlugin;
import com.phishnet.plugin.testplugins.ThrowingTestPlugin;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static com.phishnet.metrics.MetricsText.value;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PluginRunnerTest {

    private final ByteArrayOutputStream errBytes = new ByteArrayOutputStream();
    private final PrintStream err = new PrintStream(errBytes, true, StandardCharsets.UTF_8);

    private String warnings() {
        return errBytes.toString(StandardCharsets.UTF_8);
    }

    private static final ScanContext CONTEXT = ScanContext.builder(ScanContext.TargetType.URL, "https://example.com/login")
            .url("https://example.com/login", "example.com", "example.com", "com", "/login", "")
            .build();

    /** A plugin set holding {@code plugins} as they are, without any JAR. */
    private static PluginSet setOf(ScoringPlugin... plugins) {
        List<LoadedPlugin> loaded = new ArrayList<>();
        for (ScoringPlugin plugin : plugins) {
            loaded.add(LoadedPlugin.loaded(Path.of(plugin.metadata().name() + ".jar"), plugin.metadata(), plugin));
        }
        return new PluginSet(null, loaded, List.of());
    }

    /** A plugin called {@code name} that answers every call with {@code behavior}. */
    private static ScoringPlugin plugin(String name, Behavior behavior) {
        return new ScoringPlugin() {
            @Override
            public PluginMetadata metadata() {
                return new PluginMetadata(name, "1.0", "");
            }

            @Override
            public PluginResult evaluate(ScanContext context) throws Exception {
                return behavior.evaluate(context);
            }
        };
    }

    @FunctionalInterface
    private interface Behavior {
        PluginResult evaluate(ScanContext context) throws Exception;
    }

    private static Behavior sleepFor(Duration duration) {
        return context -> {
            Thread.sleep(duration.toMillis());
            return PluginResult.flag(99, "too late");
        };
    }

    // --- results ---------------------------------------------------------------------

    @Test
    void returnsTheFlaggedResultsInPluginOrder() {
        PluginSet set = setOf(
                plugin("First", c -> PluginResult.flag(10, "first")),
                plugin("Quiet", c -> PluginResult.none()),
                plugin("Second", c -> PluginResult.flag(-5, "second", "detail")));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofSeconds(5), err)) {
            List<PluginRunner.Finding> findings = runner.evaluate(CONTEXT);

            assertEquals(List.of("First", "Second"), findings.stream().map(f -> f.plugin().name()).toList());
            assertEquals(10, findings.get(0).result().score());
            assertEquals("second", findings.get(1).result().label());
            assertEquals("detail", findings.get(1).result().detail());
        }
        assertEquals("", warnings());
    }

    @Test
    void thePluginSeesTheContextItIsGiven() {
        List<ScanContext> seen = new ArrayList<>();
        PluginSet set = setOf(plugin("Recorder", c -> {
            seen.add(c);
            return PluginResult.none();
        }));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofSeconds(5), err)) {
            runner.evaluate(CONTEXT);
        }
        assertEquals(List.of(CONTEXT), seen);
    }

    @Test
    void withNoPluginsNothingRuns() {
        assertTrue(PluginRunner.none().isEmpty());
        assertEquals(List.of(), PluginRunner.none().evaluate(CONTEXT));
        try (PluginRunner runner = new PluginRunner(PluginSet.none(), Duration.ofSeconds(1), err)) {
            assertTrue(runner.isEmpty());
            assertEquals(List.of(), runner.evaluate(CONTEXT));
        }
    }

    // --- timeouts ----------------------------------------------------------------------

    @Test
    void aPluginThatRunsOverItsTimeLimitIsSkippedAndTheOthersStillCount() {
        PluginSet set = setOf(
                plugin("Slow", sleepFor(Duration.ofSeconds(30))),
                plugin("Fast", c -> PluginResult.flag(20, "fast")));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofMillis(100), err)) {
            List<PluginRunner.Finding> findings = assertTimeoutPreemptively(Duration.ofSeconds(5),
                    () -> runner.evaluate(CONTEXT));

            assertEquals(List.of("Fast"), findings.stream().map(f -> f.plugin().name()).toList());
        }
        assertTrue(warnings().contains(
                "Warning: plugin Slow took longer than 100 ms on https://example.com/login and was skipped"), warnings());
    }

    @Test
    void aTimedOutCallIsInterrupted() throws InterruptedException {
        CountDownLatch interrupted = new CountDownLatch(1);
        PluginSet set = setOf(plugin("Sleeper", c -> {
            try {
                Thread.sleep(30_000);
            } catch (InterruptedException e) {
                interrupted.countDown();
                throw e;
            }
            return PluginResult.none();
        }));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofMillis(50), err)) {
            runner.evaluate(CONTEXT);
            assertTrue(interrupted.await(5, TimeUnit.SECONDS), "the plugin's thread was never interrupted");
        }
    }

    @Test
    void aPluginThatTimesOutThreeTimesInARowIsTurnedOff() {
        AtomicInteger calls = new AtomicInteger();
        PluginSet set = setOf(plugin("Hang", c -> {
            calls.incrementAndGet();
            Thread.sleep(30_000);
            return PluginResult.none();
        }));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofMillis(30), err)) {
            for (int i = 0; i < 6; i++) {
                runner.evaluate(CONTEXT);
            }
        }
        assertEquals(PluginRunner.MAX_CONSECUTIVE_TIMEOUTS, calls.get());
        assertTrue(warnings().contains(
                "Warning: plugin Hang timed out 3 times in a row and is turned off for the rest of this run"),
                warnings());
        assertFalse(warnings().contains("keeps failing"), warnings());
    }

    @Test
    void aCallThatFinishesInTimeResetsTheTimeoutCount() {
        AtomicInteger calls = new AtomicInteger();
        // Slow, slow, fast, slow, slow, fast...: never three timeouts in a row.
        PluginSet set = setOf(plugin("Sometimes", c -> {
            if (calls.incrementAndGet() % 3 != 0) {
                Thread.sleep(30_000);
            }
            return PluginResult.flag(5, "on time");
        }));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofMillis(200), err)) {
            int flagged = 0;
            for (int i = 0; i < 9; i++) {
                flagged += runner.evaluate(CONTEXT).size();
            }
            assertEquals(3, flagged);
        }
        assertEquals(9, calls.get());
        assertFalse(warnings().contains("turned off"), warnings());
    }

    @Test
    void aSlowPluginLoadedFromAJarIsStoppedByTheTimeLimit(@TempDir Path dir) throws Exception {
        PluginJars.plugin(dir.resolve("slow.jar"), SlowTestPlugin.class);
        PluginJars.plugin(dir.resolve("so-keyword.jar"), KeywordTestPlugin.class);
        try (PluginSet set = PluginLoader.load(dir);
             PluginRunner runner = new PluginRunner(set, Duration.ofMillis(200), err)) {
            long start = System.nanoTime();
            List<PluginRunner.Finding> findings = runner.evaluate(CONTEXT);
            long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

            assertEquals(List.of("KeywordTest"), findings.stream().map(f -> f.plugin().name()).toList());
            assertTrue(millis < 5_000, "took " + millis + " ms");
        }
        assertTrue(warnings().contains("plugin SlowTest took longer than 200 ms"), warnings());
    }

    // --- failures -------------------------------------------------------------------------

    @Test
    void aPluginThatThrowsIsSkippedWithAWarning() {
        PluginSet set = setOf(
                plugin("Broken", c -> {
                    throw new IllegalArgumentException("bad input");
                }),
                plugin("Fine", c -> PluginResult.flag(15, "fine")));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofSeconds(5), err)) {
            List<PluginRunner.Finding> findings = runner.evaluate(CONTEXT);

            assertEquals(List.of("Fine"), findings.stream().map(f -> f.plugin().name()).toList());
        }
        assertTrue(warnings().contains("Warning: plugin Broken failed on https://example.com/login and was skipped: "
                + "IllegalArgumentException: bad input"), warnings());
    }

    @Test
    void errorsAreCaughtToo() {
        PluginSet set = setOf(plugin("Overflow", c -> {
            throw new StackOverflowError();
        }));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofSeconds(5), err)) {
            assertEquals(List.of(), runner.evaluate(CONTEXT));
        }
        assertTrue(warnings().contains("plugin Overflow failed on https://example.com/login and was skipped: "
                + "StackOverflowError"), warnings());
    }

    @Test
    void aThrowingPluginLoadedFromAJarIsSkipped(@TempDir Path dir) throws Exception {
        PluginJars.plugin(dir.resolve("throwing.jar"), ThrowingTestPlugin.class);
        try (PluginSet set = PluginLoader.load(dir);
             PluginRunner runner = new PluginRunner(set, Duration.ofSeconds(5), err)) {
            assertEquals(List.of(), runner.evaluate(CONTEXT));
        }
        assertTrue(warnings().contains("plugin ThrowingTest failed on https://example.com/login and was skipped: "
                + "IllegalStateException: boom"), warnings());
    }

    @Test
    void aNullResultIsSkippedWithAWarning() {
        PluginSet set = setOf(plugin("Nothing", c -> null));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofSeconds(5), err)) {
            assertEquals(List.of(), runner.evaluate(CONTEXT));
        }
        assertTrue(warnings().contains("plugin Nothing failed on https://example.com/login and was skipped: "
                + "evaluate() returned null"), warnings());
    }

    @Test
    void warningsAboutOnePluginStopAfterAFew() {
        PluginSet set = setOf(plugin("Noisy", c -> {
            throw new IllegalStateException("again");
        }));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofSeconds(5), err)) {
            for (int i = 0; i < 10; i++) {
                runner.evaluate(CONTEXT);
            }
        }
        String text = warnings();
        assertEquals(PluginRunner.MAX_WARNINGS, text.split("plugin Noisy failed", -1).length - 1, text);
        assertTrue(text.contains("Warning: plugin Noisy keeps failing; further warnings about it are not shown"), text);
    }

    // --- threads ----------------------------------------------------------------------------

    @Test
    void canBeUsedFromSeveralThreadsAtOnce() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        PluginSet set = setOf(plugin("Counter", c -> {
            calls.incrementAndGet();
            return PluginResult.flag(1, "counted");
        }));
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try (PluginRunner runner = new PluginRunner(set, Duration.ofSeconds(5), err)) {
            List<Future<Integer>> results = new ArrayList<>();
            for (int i = 0; i < 200; i++) {
                results.add(pool.submit(() -> runner.evaluate(CONTEXT).size()));
            }
            int total = 0;
            for (Future<Integer> result : results) {
                total += result.get(10, TimeUnit.SECONDS);
            }
            assertEquals(200, total);
        } finally {
            pool.shutdownNow();
        }
        assertEquals(200, calls.get());
    }

    @Test
    void pluginThreadsDoNotKeepTheJvmAlive() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        Thread[] worker = new Thread[1];
        PluginSet set = setOf(plugin("Stubborn", c -> {
            worker[0] = Thread.currentThread();
            started.countDown();
            // Ignores interruption entirely.
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (System.nanoTime() < end) {
                Thread.onSpinWait();
            }
            return PluginResult.none();
        }));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofMillis(20), err)) {
            runner.evaluate(CONTEXT);
            assertTrue(started.await(5, TimeUnit.SECONDS));
            assertTrue(worker[0].isDaemon());
        }
    }

    @Test
    void everyCallIsCountedAndFailuresAreCountedApart() {
        PhishNetMetrics metrics = PhishNetMetrics.create();
        PluginSet set = setOf(
                plugin("Flagger", c -> PluginResult.flag(10, "flagged")),
                plugin("Quiet", c -> PluginResult.none()),
                plugin("Broken", c -> {
                    throw new IllegalStateException("boom");
                }),
                plugin("Nothing", c -> null));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofSeconds(5), err, metrics)) {
            runner.evaluate(CONTEXT);
            runner.evaluate(CONTEXT);
        }

        String scrape = metrics.scrape();
        for (String name : List.of("Flagger", "Quiet", "Broken", "Nothing")) {
            assertEquals(2, value(scrape, "phishnet_plugin_evaluations_total{plugin=\"" + name + "\"}"), name);
        }
        assertEquals(0, value(scrape, "phishnet_plugin_failures_total{plugin=\"Flagger\"}"));
        assertEquals(0, value(scrape, "phishnet_plugin_failures_total{plugin=\"Quiet\"}"));
        assertEquals(2, value(scrape, "phishnet_plugin_failures_total{plugin=\"Broken\"}"));
        assertEquals(2, value(scrape, "phishnet_plugin_failures_total{plugin=\"Nothing\"}"));
    }

    @Test
    void timeoutsCountAsFailuresAndATurnedOffPluginIsNoLongerCalled() {
        PhishNetMetrics metrics = PhishNetMetrics.create();
        PluginSet set = setOf(plugin("Hang", sleepFor(Duration.ofSeconds(5))));
        try (PluginRunner runner = new PluginRunner(set, Duration.ofMillis(30), err, metrics)) {
            for (int i = 0; i < PluginRunner.MAX_CONSECUTIVE_TIMEOUTS + 2; i++) {
                runner.evaluate(CONTEXT);
            }
        }

        String scrape = metrics.scrape();
        assertEquals(PluginRunner.MAX_CONSECUTIVE_TIMEOUTS,
                value(scrape, "phishnet_plugin_evaluations_total{plugin=\"Hang\"}"));
        assertEquals(PluginRunner.MAX_CONSECUTIVE_TIMEOUTS,
                value(scrape, "phishnet_plugin_failures_total{plugin=\"Hang\"}"));
    }
}
