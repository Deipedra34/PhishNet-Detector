# Performance

How fast PhishNet Detector scans, how that is measured, and the numbers to compare
future changes against.

## Running the benchmarks

The benchmarks are JUnit tests tagged `benchmark`
([`ScanBenchmarkTest`](src/test/java/com/phishnet/cli/ScanBenchmarkTest.java)), left out of
the normal `mvn test` run. Run them on their own, without the JaCoCo agent (which slows
code down):

```bash
mvn test -Dgroups=benchmark -DexcludedGroups=none -Djacoco.skip=true
```

They take about ten minutes, print their results, and write them to
`target/benchmark-results.md`. Everything stays offline: WHOIS is either off or a fake
server with a fixed delay, threat feeds are off, and all history files go to a temporary
directory.

| Scenario | What it measures |
| --- | --- |
| Scan pipeline | 10,000 URLs through `UrlScanner` (parse, analyze, score): one thread vs. the default thread pool. No WHOIS, no output, no history. |
| WHOIS-bound batch | 1,000 URLs on 100 domains, against a fake WHOIS server that answers each query after 20 ms. Counts the queries, which shows the per-batch domain cache at work. |
| `phishnet --batch` end to end | 10,000 URLs through `Main` exactly as the CLI runs them, with human-readable output, without and with the scan history (CSV file and SQLite database). Reports the peak heap in use, sampled every 2 ms. |
| Startup | A new JVM per run, from process start to exit, for a single `--url` scan: minimal flags, with the scan history, and with the ML model loaded. |

Each time is the median of 3 runs (5 for startup), after a warm-up. Treat the numbers as
comparable on one machine, not across machines. The sampled peak heap includes garbage
that hasn't been collected yet, so it depends on the heap size and GC timing.

## Baseline (3.1.0)

Measured before any optimization, on Windows 11, Java 26.0.2, 32 CPU cores, 16 GB max
heap (the JVM default on that machine):

**Scan pipeline, 10,000 URLs** (parse, analyze, score; no WHOIS, no I/O)

| Threads | Median time | URLs/s |
| --- | --- | --- |
| 1 | 284 ms | 35,147 |
| 32 | 41 ms | 239,706 |

**WHOIS-bound batch, 1,000 URLs on 100 domains** (fake WHOIS server, 20 ms per query)

| Threads | Median time | WHOIS queries |
| --- | --- | --- |
| 1 | 2,161 ms | 100 |
| 32 | 87 ms | 100 |

**`phishnet --batch` end to end, 10,000 URLs** (`--no-whois --no-ml --no-threat-feeds`,
human-readable output)

| Scan history | Threads | Median time | URLs/s | Peak heap used (sampled) |
| --- | --- | --- | --- | --- |
| off | 1 | 245 ms | 40,675 | 62 MB |
| off | 32 | 59 ms | 169,344 | 65 MB |
| CSV + database | 1 | 86,658 ms | 115 | 87 MB |
| CSV + database | 32 | 100,685 ms | 99 | 141 MB |

**Startup: new JVM to first result** (`java -cp ... Main --url ...`, median of 5)

| Mode | Median time |
| --- | --- |
| `--no-ml --no-threat-feeds --no-history --no-history-db -q` | 331 ms |
| as above, with the scan history CSV and database | 430 ms |
| `--no-threat-feeds`, ML model loaded, human-readable report | 347 ms |

### What the baseline shows

- **The scan history dominates batch runs.** Scanning 10,000 URLs takes a quarter of a
  second; recording them takes almost a minute and a half, and more threads don't help,
  because the history is written from one thread. Timing each history on its own (single
  runs of the jar) put the CSV file at about 0.7 s per 10,000 rows and the SQLite database
  at more than 2 minutes: every row opens its own connection and commits its own
  transaction, which waits for the disk each time.
- **Within the scan itself**, a CPU profile (Java Flight Recorder, 100,000 URLs on one
  thread) put about 74% of the time in typosquatting detection. The largest parts were
  `String.split("[-_]")`, which compiles a new regular expression for every URL (about
  40% of the samples), and lowercasing and iterating over the configured brand list again
  for every brand of every URL.
- **Startup** is mostly the JVM, picocli, and loading the YAML config. A plain-text scan
  also loads about 380 Jackson classes it doesn't use: the JSON formatter and the history
  database create their JSON mappers up front.
- **WHOIS** results are already cached per batch: 1,000 URLs on 100 domains cost exactly
  100 queries, with 1 thread or 32.
