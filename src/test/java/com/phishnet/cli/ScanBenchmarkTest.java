package com.phishnet.cli;

import com.phishnet.analyzer.DomainAgeChecker;
import com.phishnet.analyzer.UrlAnalyzer;
import com.phishnet.analyzer.WhoisClient;
import com.phishnet.batch.ParallelScanner;
import com.phishnet.batch.UrlScanner;
import com.phishnet.model.PhishNetConfig;
import com.phishnet.scoring.RiskScorer;
import com.phishnet.util.ConfigLoader;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Performance benchmarks - not part of the normal test run (the {@code benchmark} tag is
 * excluded in pom.xml). Run them with:
 *
 * <pre>mvn test -Dgroups=benchmark -DexcludedGroups=none -Djacoco.skip=true</pre>
 *
 * Results are printed and written to {@code target/benchmark-results.md}; see
 * PERFORMANCE.md for how to read them. Every scenario stays offline: WHOIS is either
 * off or a fake client with a fixed delay, threat feeds are off, and all history files
 * go to a temporary directory.
 */
@Tag("benchmark")
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class ScanBenchmarkTest {

    /** Size of the large batch, as in the performance goals. */
    private static final int LARGE_BATCH = 10_000;
    /** Timed repetitions per scenario; the median is reported. */
    private static final int RUNS = 3;

    private static final List<String> RESULTS = new ArrayList<>();
    private static List<String> corpus;

    @TempDir
    static Path tempDir;

    @BeforeAll
    static void setUp() throws IOException {
        corpus = corpus(LARGE_BATCH);
        record("# Benchmark results");
        record("");
        record("- Java " + Runtime.version() + ", " + Runtime.getRuntime().availableProcessors()
                + " CPU cores, max heap " + Runtime.getRuntime().maxMemory() / (1024 * 1024) + " MB");
        record("- Default thread count: " + ParallelScanner.defaultThreads());
        record("");
        // JIT warm-up, so the first measured scenario isn't paying for it.
        UrlScanner scanner = scanner(UrlScanner.SKIP_DOMAIN_AGE);
        for (String url : corpus.subList(0, 3_000)) {
            scanner.scan(url);
        }
    }

    @AfterAll
    static void writeResults() throws IOException {
        Path out = Path.of("target", "benchmark-results.md");
        Files.createDirectories(out.getParent());
        Files.write(out, RESULTS, StandardCharsets.UTF_8);
    }

    // --- 1. scan pipeline throughput: sequential vs. the thread pool ---------------------

    @Test
    @Order(1)
    void scanThroughputSequentialVersusThreadPool() throws InterruptedException {
        UrlScanner scanner = scanner(UrlScanner.SKIP_DOMAIN_AGE);
        record("## Scan pipeline, " + LARGE_BATCH + " URLs (parse, analyze, score; no WHOIS, no I/O)");
        record("");
        record("| Threads | Median time | URLs/s |");
        record("| --- | --- | --- |");
        for (int threads : threadCounts()) {
            long nanos = median(() -> timeNanos(() -> runParallel(scanner, corpus, threads)));
            record(String.format(Locale.ROOT, "| %d | %s | %,.0f |", threads, ms(nanos), LARGE_BATCH / seconds(nanos)));
        }
        record("");
    }

    @Test
    @Order(2)
    void whoisBoundBatchSequentialVersusThreadPool() throws InterruptedException {
        // 1,000 URLs on 100 registrable domains: each domain's age is looked up once per batch.
        List<String> urls = new ArrayList<>();
        for (int i = 0; i < 1_000; i++) {
            urls.add("https://example-store-" + (i % 100) + ".com/item/" + i);
        }
        record("## WHOIS-bound batch, 1,000 URLs on 100 domains (fake WHOIS server, 20 ms per query)");
        record("");
        record("| Threads | Median time | WHOIS queries |");
        record("| --- | --- | --- |");
        for (int threads : threadCounts()) {
            AtomicInteger queries = new AtomicInteger();
            long[] times = new long[RUNS];
            for (int run = 0; run < RUNS; run++) {
                queries.set(0);
                // A new checker per run, like a new `phishnet --batch` process.
                DomainAgeChecker checker = new DomainAgeChecker(slowWhois(queries, 20));
                UrlScanner scanner = scanner(analysis -> checker.check(analysis.components()));
                times[run] = timeNanos(() -> runParallel(scanner, urls, threads));
            }
            Arrays.sort(times);
            record(String.format(Locale.ROOT, "| %d | %s | %d |", threads, ms(times[RUNS / 2]), queries.get()));
        }
        record("");
    }

    @Test
    @Order(3)
    void whoisReferralsAcrossThreads() throws InterruptedException {
        // TLDs without a built-in registry server need an IANA referral first.
        String[] tlds = {"xyz", "top", "tk", "online", "shop"};
        List<String> urls = new ArrayList<>();
        for (int i = 0; i < 1_000; i++) {
            urls.add("https://example-store-" + (i % 100) + "." + tlds[i % tlds.length] + "/item/" + i);
        }
        record("## WHOIS-bound batch, 1,000 URLs on 100 domains in 5 TLDs that need an IANA referral"
                + " (fake WHOIS server, 20 ms per query)");
        record("");
        record("| Threads | Median time | IANA referral queries | All WHOIS queries |");
        record("| --- | --- | --- | --- |");
        for (int threads : threadCounts()) {
            AtomicInteger queries = new AtomicInteger();
            AtomicInteger referrals = new AtomicInteger();
            long[] times = new long[RUNS];
            for (int run = 0; run < RUNS; run++) {
                queries.set(0);
                referrals.set(0);
                WhoisClient slow = slowWhois(queries, 20);
                DomainAgeChecker checker = new DomainAgeChecker((server, query, timeout) -> {
                    if (server.equals("whois.iana.org")) {
                        referrals.incrementAndGet();
                    }
                    return slow.query(server, query, timeout);
                });
                UrlScanner scanner = scanner(analysis -> checker.check(analysis.components()));
                times[run] = timeNanos(() -> runParallel(scanner, urls, threads));
            }
            Arrays.sort(times);
            record(String.format(Locale.ROOT, "| %d | %s | %d | %d |", threads, ms(times[RUNS / 2]),
                    referrals.get(), queries.get()));
        }
        record("");
    }

    // --- 2. end to end: phishnet --batch with history, and peak memory --------------------

    @Test
    @Order(4)
    void largeBatchEndToEndWithHistoryAndPeakMemory() throws IOException {
        Path batchFile = tempDir.resolve("urls.txt");
        Files.write(batchFile, corpus, StandardCharsets.UTF_8);
        record("## `phishnet --batch` end to end, " + LARGE_BATCH
                + " URLs (--no-whois --no-ml --no-threat-feeds, human-readable output)");
        record("");
        record("| Scan history | Threads | Median time | URLs/s | Peak heap used (sampled) |");
        record("| --- | --- | --- | --- | --- |");
        for (boolean history : new boolean[] {false, true}) {
            for (int threads : threadCounts()) {
                long[] times = new long[RUNS];
                long peak = 0;
                for (int run = 0; run < RUNS; run++) {
                    Path runDir = Files.createTempDirectory(tempDir, "run");
                    List<String> args = new ArrayList<>(List.of("--batch", batchFile.toString(),
                            "--threads", Integer.toString(threads),
                            "--no-whois", "--no-ml", "--no-threat-feeds", "--no-color"));
                    args.addAll(history
                            ? List.of("--history-file", runDir.resolve("history.csv").toString(),
                                    "--history-db", runDir.resolve("history.db").toString())
                            : List.of("--no-history", "--no-history-db"));
                    MemorySampler sampler = MemorySampler.start();
                    long start = System.nanoTime();
                    int exit = Main.run(args.toArray(String[]::new), discard(), discard(), OFFLINE_WHOIS);
                    times[run] = System.nanoTime() - start;
                    peak = Math.max(peak, sampler.stop());
                    assertEquals(0, exit);
                    if (history) {
                        assertEquals(LARGE_BATCH + 1, Files.readAllLines(runDir.resolve("history.csv")).size());
                    }
                }
                Arrays.sort(times);
                long nanos = times[RUNS / 2];
                record(String.format(Locale.ROOT, "| %s | %d | %s | %,.0f | %d MB |",
                        history ? "CSV + database" : "off", threads, ms(nanos),
                        LARGE_BATCH / seconds(nanos), peak / (1024 * 1024)));
            }
        }
        record("");
    }

    // --- 3. JVM startup to first scan (separate processes) --------------------------------

    @Test
    @Order(5)
    void startupToFirstScan() throws IOException, InterruptedException {
        Path model = tempDir.resolve("model.json");
        String[] minimal = {"--url", "https://example.com/login", "--no-whois", "--no-threat-feeds", "--no-ml",
                "--no-history", "--no-history-db", "-q"};
        String[] withMl = {"--url", "https://example.com/login", "--no-whois", "--no-threat-feeds",
                "--model", model.toString(), "--no-history", "--no-history-db", "--no-color"};
        String[] withHistory = {"--url", "https://example.com/login", "--no-whois", "--no-threat-feeds", "--no-ml",
                "--history-file", tempDir.resolve("startup.csv").toString(),
                "--history-db", tempDir.resolve("startup.db").toString(), "-q"};
        launch(withMl); // trains and saves the model, so the timed runs only load it
        record("## Startup: new JVM to first result (`java -cp ... Main --url ...`, median of 5)");
        record("");
        record("| Mode | Median time |");
        record("| --- | --- |");
        record("| `--no-ml --no-threat-feeds --no-history --no-history-db -q` | " + ms(medianLaunch(minimal)) + " |");
        record("| as above, with the scan history CSV and database | " + ms(medianLaunch(withHistory)) + " |");
        record("| `--no-threat-feeds`, ML model loaded, human-readable report | " + ms(medianLaunch(withMl)) + " |");
        record("");
    }

    private static long medianLaunch(String[] args) throws IOException, InterruptedException {
        long[] times = new long[5];
        for (int i = 0; i < times.length; i++) {
            times[i] = launch(args);
        }
        Arrays.sort(times);
        return times[times.length / 2];
    }

    /** Runs the CLI in a new JVM and returns its wall-clock time, process start to exit. */
    private static long launch(String[] args) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-Duser.language=en", "-Duser.country=US",
                "-cp", System.getProperty("java.class.path"), Main.class.getName()));
        command.addAll(List.of(args));
        long start = System.nanoTime();
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        try (InputStream output = process.getInputStream()) {
            output.transferTo(OutputStream.nullOutputStream());
        }
        int exit = process.waitFor();
        long nanos = System.nanoTime() - start;
        assertTrue(exit == 0 || exit == 1, "unexpected exit code " + exit);
        return nanos;
    }

    // --- helpers -----------------------------------------------------------------------

    private static final WhoisClient OFFLINE_WHOIS = (server, query, timeoutMillis) -> {
        throw new IOException("network disabled in benchmarks");
    };

    /** A WHOIS server that answers every query after {@code delayMillis}: the IANA referral, then a creation date. */
    private static WhoisClient slowWhois(AtomicInteger queries, long delayMillis) {
        return (server, query, timeoutMillis) -> {
            queries.incrementAndGet();
            try {
                Thread.sleep(delayMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted", e);
            }
            return server.equals("whois.iana.org")
                    ? "refer:        whois.example-registry.test\n"
                    : "Domain Name: " + query + "\nCreation Date: 2015-03-01T00:00:00Z\n";
        };
    }

    private static UrlScanner scanner(UrlScanner.DomainAgeLookup domainAge) {
        PhishNetConfig config = ConfigLoader.loadDefault();
        return new UrlScanner(new UrlAnalyzer(config), domainAge, new RiskScorer(config));
    }

    private static void runParallel(UrlScanner scanner, List<String> urls, int threads) {
        try {
            List<UrlScanner.Result> results = new ParallelScanner(threads).run(urls, scanner::scan,
                    (index, result) -> { }, (completed, total) -> { });
            assertEquals(urls.size(), results.size());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static int[] threadCounts() {
        int defaults = ParallelScanner.defaultThreads();
        return defaults == 1 ? new int[] {1} : new int[] {1, defaults};
    }

    /**
     * {@code size} URLs cycling through the phishing and legitimate fixtures, each made
     * unique with a query parameter - so domains repeat, as in a real list.
     */
    static List<String> corpus(int size) throws IOException {
        List<String> fixtures = new ArrayList<>();
        for (String resource : new String[] {"/urls/phishing_urls.txt", "/urls/legitimate_urls.txt"}) {
            try (InputStream in = ScanBenchmarkTest.class.getResourceAsStream(resource)) {
                for (String line : new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\n")) {
                    String url = line.strip();
                    if (!url.isEmpty() && !url.startsWith("#")) {
                        fixtures.add(url);
                    }
                }
            }
        }
        List<String> urls = new ArrayList<>(size);
        for (int i = 0; i < size; i++) {
            String base = fixtures.get(i % fixtures.size());
            urls.add(base + (base.contains("?") ? "&" : "?") + "n=" + i);
        }
        return urls;
    }

    private interface Task {
        void run() throws Exception;
    }

    private static long timeNanos(Task task) {
        long start = System.nanoTime();
        try {
            task.run();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return System.nanoTime() - start;
    }

    private static long median(LongSupplier measurement) {
        long[] times = new long[RUNS];
        for (int i = 0; i < RUNS; i++) {
            times[i] = measurement.getAsLong();
        }
        Arrays.sort(times);
        return times[RUNS / 2];
    }

    private static PrintStream discard() {
        return new PrintStream(OutputStream.nullOutputStream(), false, StandardCharsets.UTF_8);
    }

    private static String ms(long nanos) {
        return String.format(Locale.ROOT, "%,d ms", nanos / 1_000_000);
    }

    private static double seconds(long nanos) {
        return nanos / 1e9;
    }

    private static void record(String line) {
        RESULTS.add(line);
        System.out.println(line);
    }

    /** Samples used heap every 2 ms on a background thread and keeps the highest value. */
    private static final class MemorySampler {
        private final AtomicLong peak = new AtomicLong();
        private volatile boolean running = true;
        private final Thread thread;

        private MemorySampler() {
            thread = new Thread(() -> {
                Runtime runtime = Runtime.getRuntime();
                while (running) {
                    peak.accumulateAndGet(runtime.totalMemory() - runtime.freeMemory(), Math::max);
                    try {
                        Thread.sleep(2);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }, "memory-sampler");
            thread.setDaemon(true);
        }

        static MemorySampler start() {
            System.gc();
            MemorySampler sampler = new MemorySampler();
            sampler.thread.start();
            return sampler;
        }

        long stop() {
            running = false;
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return peak.get();
        }
    }
}
