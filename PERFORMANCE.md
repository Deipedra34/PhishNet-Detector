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

They take a few minutes, print their results, and write them to
`target/benchmark-results.md`. Everything stays offline: WHOIS is either off or a fake
server with a fixed delay, threat feeds are off, and all history files go to a temporary
directory.

| Scenario | What it measures |
| --- | --- |
| Scan pipeline | 10,000 URLs through `UrlScanner` (parse, analyze, score): one thread vs. the default thread pool. No WHOIS, no output, no history. |
| WHOIS-bound batch | 1,000 URLs on 100 domains, against a fake WHOIS server that answers each query after 20 ms. Counts the queries, which shows the per-batch domain cache at work. |
| WHOIS referrals | The same, on 5 TLDs that have no built-in registry server, so each needs an IANA referral first. Counts the referral queries separately (added in 3.2.0). |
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

## After optimization (3.2.0)

Both columns come from the same harness, run back to back on the same machine: first
on the 3.1.0 code, then on 3.2.0. (The "before" column differs a little from the baseline
above, measured earlier in a separate run; that difference is run-to-run noise.)

| Scenario | 3.1.0 | 3.2.0 | Change |
| --- | --- | --- | --- |
| `--batch` 10,000 URLs, scan history on, 1 thread | 82,563 ms | 1,035 ms | about 80x faster |
| `--batch` 10,000 URLs, scan history on, 32 threads | 81,237 ms | 974 ms | about 83x faster |
| `--batch` 10,000 URLs, scan history off, 1 thread | 234 ms | 236 ms | no change |
| `--batch` 10,000 URLs, scan history off, 32 threads | 68 ms | 64 ms | within noise |
| Scan pipeline, 10,000 URLs, 1 thread | 272 ms | 206 ms | 24% less time |
| Scan pipeline, 10,000 URLs, 32 threads | 40 ms | 35 ms | 12% less time |
| WHOIS-bound batch, 32 threads: time / queries | 86 ms / 100 | 86 ms / 100 | no change (already cached) |
| WHOIS referrals, 32 threads: IANA queries | 32 | 5 | one per TLD |
| WHOIS referrals, 32 threads: time | 106 ms | 107 ms | no change |
| Startup, `--no-ml --no-threat-feeds --no-history --no-history-db -q` | 323 ms | 246 ms | 24% less time |
| Startup, with the scan history CSV and database | 427 ms | 429 ms | no change |
| Startup, ML model loaded, human-readable report | 342 ms | 340 ms | no change |
| Peak heap, `--batch` with history, 1 / 32 threads (sampled) | 124 / 123 MB | 107 / 74 MB | see below |

### What was changed, and why

- **Scan history database: batched writes** (the bottleneck). In `--batch` mode the
  database rows now share one connection and are committed in transactions of up to 500
  rows (or after at most a second), instead of opening a connection and committing a
  transaction - with a disk sync - for every row. The rows, their order, and their
  timestamps are exactly the same. If the run is interrupted, a shutdown hook commits
  what is waiting; if a commit fails, its rows are written one at a time, with the same
  warning as before. Single scans, the REST API, the mail monitor, and queue workers
  still write one row at a time, since they record one scan at a time.
- **Regular expressions compiled once.** `String.split("[-_]")` in the typosquatting check
  and the ML feature extractor compiled a pattern for every URL; they now use a
  `Pattern` compiled once. The same goes for the WHOIS referral clean-up and the mail
  monitor's header clean-up, which run per response or per message.
- **Brand names prepared once.** The typosquatting and homograph checks lowercased every
  configured brand name, through the config's read-only list wrapper, for every scanned
  URL. The analyzer now does that once when it's created. English messages are also
  resolved once instead of on every signal.
- **Shared WHOIS referral lookups.** Domain results were already cached per batch, with
  concurrent lookups of the same domain sharing one query. The IANA referral cache (which
  registry serves a TLD) wasn't: threads that met a new TLD at the same moment each
  queried IANA. They now share one query. This doesn't make a batch faster, since those
  queries ran in parallel anyway, but it sends a fifth as many queries to IANA in the test
  above. A failed referral isn't shared, so a failure is reported exactly as before.
- **Less loaded at startup.** The JSON formatter and the history database created their
  Jackson mappers up front, loading about 380 classes even for a plain-text scan with
  `--no-history-db`; they're now created on first use. With `--no-threat-feeds` the threat
  feed service isn't created at all. The ML model was already loaded only when its
  output is shown. A minimal scan now loads about 400 non-JDK classes instead of about
  775. Runs that do need Jackson - writing the history database, or loading the ML
  model - start as fast as before.

### Checked and left as is

- **Queue worker resources.** Code review found every queue connection, WHOIS socket,
  database connection, and file closed, and every thread pool shut down. A new test
  (`QueueWorkerResourceTest`) runs a worker through 1,500 jobs with a queue connection
  that keeps dropping and checks connections, threads, file handles (on Linux), and
  retained heap. On Windows, the test JVM's handle count was also sampled from outside
  during the run: it stayed flat at about 570 while 1,500 jobs each opened and closed a
  database connection and the CSV file. No leak was found, so nothing needed fixing.
- **The scan-history CSV file** is still opened, locked, and closed for every row: about
  0.7 s per 10,000 rows. The lock is what keeps several worker processes from
  interleaving rows in one file, so it stays.
- **Memory.** A `--batch` run keeps every result until the end, because the report is
  printed in input order after scanning finishes. That is unchanged, since output must
  stay identical. The sampled peaks in the table move with garbage-collection timing
  more than with these changes; don't read them as a memory improvement.

### Correctness

None of this changes any output. `GoldenOutputTest` compares the output of the new code
with golden files generated by the 3.1.0 code: `--json`, quiet, and verbose reports
(English and Turkish), email scans, domain-age scoring with a fake WHOIS server, ML
features, and every row written to the scan-history CSV file and database. Every commit
in this work was checked against them, along with the full test suite.
