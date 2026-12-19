package com.phishnet.queue;

import com.phishnet.analyzer.DomainAgeChecker;
import com.phishnet.analyzer.UrlAnalyzer;
import com.phishnet.analyzer.WhoisClient;
import com.phishnet.batch.UrlScanner;
import com.phishnet.cli.HistoryWriter;
import com.phishnet.history.HistoryDatabase;
import com.phishnet.history.HistoryFilter;
import com.phishnet.model.PhishNetConfig;
import com.phishnet.scoring.RiskScorer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.management.ManagementFactory;
import java.lang.management.OperatingSystemMXBean;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.BlockingDeque;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingDeque;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A long queue-worker run with everything `phishnet queue worker` does per job - a fresh
 * WHOIS checker, a CSV row, a database row - and a queue connection that keeps dropping,
 * checked for resources that pile up: queue connections, threads, file handles, and heap.
 */
class QueueWorkerResourceTest {

    private static final int JOBS = 1_500;
    /** The queue "connection" fails after this many takes, so the worker keeps reconnecting. */
    private static final int TAKES_PER_CONNECTION = 200;
    private static final int THREADS = 4;

    private static final PhishNetConfig CONFIG = PhishNetConfig.defaultConfig();
    private static final WhoisClient FAKE_WHOIS = (server, query, timeoutMillis) -> server.equals("whois.iana.org")
            ? "refer: whois.example-registry.test\n"
            : "Domain Name: " + query + "\nCreation Date: 2015-03-01T00:00:00Z\n";

    @TempDir
    Path tempDir;

    /** An in-memory queue whose connections fail after a while, counting opens and closes. */
    private static final class FlakyQueue implements JobQueue {
        static final Set<FlakyQueue> OPEN = ConcurrentHashMap.newKeySet();
        static final AtomicInteger OPENED = new AtomicInteger();

        private final BlockingDeque<String> jobs;
        private int takes;

        FlakyQueue(BlockingDeque<String> jobs) {
            this.jobs = jobs;
            OPEN.add(this);
            OPENED.incrementAndGet();
        }

        @Override
        public long push(List<String> payloads) {
            jobs.addAll(payloads);
            return jobs.size();
        }

        @Override
        public Optional<String> take(Duration timeout) throws QueueException {
            if (++takes > TAKES_PER_CONNECTION) {
                throw new QueueException("connection reset", null, false);
            }
            try {
                return Optional.ofNullable(jobs.pollFirst(timeout.toMillis(), TimeUnit.MILLISECONDS));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new QueueException("interrupted", e, false);
            }
        }

        @Override
        public long size() {
            return jobs.size();
        }

        @Override
        public void close() {
            OPEN.remove(this);
        }
    }

    @Test
    void aLongRunDoesNotAccumulateConnectionsThreadsFileHandlesOrHeap() throws Exception {
        BlockingDeque<String> jobs = new LinkedBlockingDeque<>();
        Instant now = Instant.parse("2026-12-01T00:00:00Z");
        for (int i = 0; i < JOBS; i++) {
            jobs.add(ScanJob.create("https://shop-" + (i % 300) + ".example" + (i % 7) + ".xyz/item/" + i, now).toJson());
        }

        PrintStream err = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);
        HistoryWriter csv = new HistoryWriter(tempDir.resolve("history.csv"), true, err);
        HistoryDatabase database = new HistoryDatabase(tempDir.resolve("history.db"), true, err);
        // A fresh checker per job, exactly as `queue worker` does (QueueCommand.WorkerCommand).
        UrlScanner scanner = new UrlScanner(new UrlAnalyzer(CONFIG),
                analysis -> new DomainAgeChecker(FAKE_WHOIS).check(analysis.components()), new RiskScorer(CONFIG));

        AtomicInteger recorded = new AtomicInteger();
        AtomicLong fdAfterWarmUp = new AtomicLong(-1);
        AtomicLong heapAfterWarmUp = new AtomicLong(-1);
        QueueWorker.Recorder recorder = result -> {
            csv.record(result.url(), HistoryWriter.TargetType.URL, result.score(), result.domainAge());
            database.recordUrl(result.url(), result.analysis().components(), result.score(), result.domainAge());
            if (recorded.incrementAndGet() == 300) {
                fdAfterWarmUp.set(openFileDescriptors());
                heapAfterWarmUp.set(retainedHeap());
            }
        };

        Set<String> threadsBefore = liveThreadNames();
        FlakyQueue.OPEN.clear();
        FlakyQueue.OPENED.set(0);
        QueueWorker worker = new QueueWorker(() -> new FlakyQueue(jobs), scanner, recorder, new NoOpListener(),
                THREADS, true, true, Duration.ofMillis(20), delay -> { });
        assertEquals(QueueWorker.Exit.STOPPED, worker.run());

        // Every job was scanned and recorded once, through many reconnects.
        assertEquals(JOBS, recorded.get());
        assertEquals(JOBS + 1, Files.readAllLines(tempDir.resolve("history.csv")).size());
        assertEquals(JOBS, database.search(new HistoryFilter(null, null, null, null, null, 0)).size());
        assertTrue(FlakyQueue.OPENED.get() >= JOBS / TAKES_PER_CONNECTION,
                "expected the worker to reconnect, opened " + FlakyQueue.OPENED.get());

        // Every queue connection that was opened has been closed.
        assertTrue(FlakyQueue.OPEN.isEmpty(), FlakyQueue.OPEN.size() + " queue connections left open");

        // No worker or helper threads outlive the run.
        Set<String> leftover = liveThreadNames();
        leftover.removeAll(threadsBefore);
        // JDK-wide helper threads that aren't the worker's. "process reaper" is started the
        // first time the JVM runs a child process; loading the SQLite driver can do that, so
        // it appears here when this is the first test class to touch the history database.
        leftover.removeIf(name -> name.startsWith("Common-Cleaner") || name.startsWith("Attach")
                || name.equals("process reaper"));
        assertTrue(leftover.isEmpty(), "threads left running: " + leftover);

        // File handles (Linux/macOS; the JDK can't count them on Windows) and retained heap
        // don't grow with the number of jobs: 1,200 more jobs after warm-up may only add noise.
        long fdAfter = openFileDescriptors();
        if (fdAfter >= 0 && fdAfterWarmUp.get() >= 0) {
            assertTrue(fdAfter - fdAfterWarmUp.get() <= 5,
                    "open file descriptors grew from " + fdAfterWarmUp.get() + " to " + fdAfter);
        }
        long heapGrowth = retainedHeap() - heapAfterWarmUp.get();
        assertTrue(heapGrowth < 16L * 1024 * 1024, "retained heap grew by " + heapGrowth / 1024 + " KB");
    }

    private static Set<String> liveThreadNames() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(Thread::isAlive)
                .map(Thread::getName)
                .collect(Collectors.toCollection(HashSet::new));
    }

    /** Open file descriptors of this JVM, or -1 where the platform doesn't report them. */
    private static long openFileDescriptors() {
        OperatingSystemMXBean os = ManagementFactory.getOperatingSystemMXBean();
        if (os instanceof com.sun.management.UnixOperatingSystemMXBean unix) {
            return unix.getOpenFileDescriptorCount();
        }
        return -1;
    }

    /** Heap still in use after the garbage collector has had a few chances to run. */
    private static long retainedHeap() {
        Runtime runtime = Runtime.getRuntime();
        long used = Long.MAX_VALUE;
        for (int i = 0; i < 5; i++) {
            System.gc();
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            used = Math.min(used, runtime.totalMemory() - runtime.freeMemory());
        }
        return used;
    }

    private static final class NoOpListener implements QueueWorker.Listener {
        @Override
        public void scanned(ScanJob job, UrlScanner.Result result) {
        }

        @Override
        public void invalidJob(String payload, String reason) {
        }

        @Override
        public void jobFailed(ScanJob job, RuntimeException error) {
        }

        @Override
        public void connectionLost(QueueException error, Duration retryIn, int attempt) {
        }

        @Override
        public void fatal(QueueException error) {
        }
    }
}
