# Changelog

All notable changes to PhishNet Detector, newest first. Versions follow
[Semantic Versioning](https://semver.org/).

From 3.3.0 on, each version's section is generated from its commit messages when the
release is tagged (see [CONTRIBUTING.md](CONTRIBUTING.md#commit-messages)). Earlier
sections were written from the release notes published on GitHub.

## [3.6.0] - 2026-12-27

### Features

- Add a Prometheus metrics registry for PhishNet ([46a585f](https://github.com/Deipedra34/PhishNet-Detector/commit/46a585fa2fab4de5d463efcb2e7da8e087a3e74d))
- Add the phishnet_scans_total counter ([076aeba](https://github.com/Deipedra34/PhishNet-Detector/commit/076aebada744934844319ad9d1aafcd63c9d57c9))
- Add the phishnet_scan_duration_seconds histogram ([c507bda](https://github.com/Deipedra34/PhishNet-Detector/commit/c507bda56f70b1b74faf4cd116a10401d1ce7f05))
- Add the phishnet_api_requests_total counter ([91a5a1f](https://github.com/Deipedra34/PhishNet-Detector/commit/91a5a1fe6cfc83357b688bbeedfd66457ca95bab))
- Add the phishnet_threat_feed_matches_total counter ([54eebe9](https://github.com/Deipedra34/PhishNet-Detector/commit/54eebe9956ba8feed9e9650451c453f1fe3cff1d))
- Add the phishnet_plugin_evaluations_total counter ([032c80a](https://github.com/Deipedra34/PhishNet-Detector/commit/032c80a65426d8e7857232e3563059264cbe81e3))
- Add the phishnet_plugin_failures_total counter ([9fa3395](https://github.com/Deipedra34/PhishNet-Detector/commit/9fa33955fa2f4a337dde633d6282a3c08be7fadb))
- Add the phishnet_rate_limit_rejections_total counter ([47e8af4](https://github.com/Deipedra34/PhishNet-Detector/commit/47e8af43ac92566af366d057cf5a8f1815516e5c))
- Let the API server record into a given metrics registry ([885d9f2](https://github.com/Deipedra34/PhishNet-Detector/commit/885d9f2e7f6f182424ac12692f36d3b8929a94e8))
- Add GET /metrics endpoint to the Javalin server ([974e7ee](https://github.com/Deipedra34/PhishNet-Detector/commit/974e7ee503c863ebceee4f6f2013d372a5c5bb67))
- Export every known scan and feed series from zero ([d82538c](https://github.com/Deipedra34/PhishNet-Detector/commit/d82538c7d535e2b197f819009ea4aef662d6ea27))
- List GET /metrics in serve's startup output ([f35e638](https://github.com/Deipedra34/PhishNet-Detector/commit/f35e638df01703602af630a81cc3239065671320))
- Let the scan service record into a given metrics registry ([2e41503](https://github.com/Deipedra34/PhishNet-Detector/commit/2e41503405993a9ff7798e65408b3bedf9be2310))
- Record URL scan count and duration metrics ([057b7bf](https://github.com/Deipedra34/PhishNet-Detector/commit/057b7bf03451fc9612e714f1d8e850709af47120))
- Record email scan count and duration metrics ([d7644d9](https://github.com/Deipedra34/PhishNet-Detector/commit/d7644d9b08d05950d5fd6efe97baf8cb0e278042))
- Record API request counts by endpoint and status code ([113aa76](https://github.com/Deipedra34/PhishNet-Detector/commit/113aa76d1ccac7d03071219949c46036b6f8d9df))
- Count requests to unknown API paths under a single endpoint label ([350914d](https://github.com/Deipedra34/PhishNet-Detector/commit/350914dfc769b5b6e029faf65657e3fc477b010b))
- Record rate limit rejection metrics ([b25f944](https://github.com/Deipedra34/PhishNet-Detector/commit/b25f94409ea2daeec2ae3d6cb2730b27cfae4883))
- Let the threat feed index record into a given metrics registry ([cef49a9](https://github.com/Deipedra34/PhishNet-Detector/commit/cef49a9e07d764451622cc6f4af5dcea17400fca))
- Record threat feed match metrics when the feed signal fires ([d6fada1](https://github.com/Deipedra34/PhishNet-Detector/commit/d6fada1fa679b42d5d887c1361f5a385d22e4090))
- Let the plugin runner record into a given metrics registry ([0564781](https://github.com/Deipedra34/PhishNet-Detector/commit/0564781ea03ac77b4c5fa72ea3421de59cedb73b))
- Record plugin evaluation metrics ([4b602ec](https://github.com/Deipedra34/PhishNet-Detector/commit/4b602ec56e415683f9af2f2893d8bf762612d924))
- Record plugin failure metrics for calls that throw or return nothing ([2ffa9ca](https://github.com/Deipedra34/PhishNet-Detector/commit/2ffa9ca558484059831f64fa02cdbc30cfe0d301))
- Count plugin calls that time out as failures ([6a61aeb](https://github.com/Deipedra34/PhishNet-Detector/commit/6a61aeb36b777b0126ba1873ad22ffed087884c3))
- Let the API server require the API key on GET /metrics ([304f251](https://github.com/Deipedra34/PhishNet-Detector/commit/304f251415153a0e5906508091721be50b826649))
- Add --metrics-require-auth flag to serve ([d5f619e](https://github.com/Deipedra34/PhishNet-Detector/commit/d5f619e7b024e38c6f113d3e6333e6fe418a9ac4))
- Say at serve startup whether GET /metrics needs the API key ([e548f29](https://github.com/Deipedra34/PhishNet-Detector/commit/e548f2933f6e2313478be7c4fb65d34ac757fd4b))
- Reject --metrics-require-auth combined with --no-auth ([240d2dc](https://github.com/Deipedra34/PhishNet-Detector/commit/240d2dcf6d2685510f4ef23319f41fcb597b3f0a))
- Add a --metrics-require-auth example to serve's help ([1fe1026](https://github.com/Deipedra34/PhishNet-Detector/commit/1fe1026cce21daef5ee8a0855e7968b33afce2d1))

### Documentation

- Add a Monitoring (Prometheus/Grafana) section to the README ([9c7ad2c](https://github.com/Deipedra34/PhishNet-Detector/commit/9c7ad2cb1e8fc7f60eada7c2e84a5e33dee12df4))
- List the exposed Prometheus metrics ([63a922c](https://github.com/Deipedra34/PhishNet-Detector/commit/63a922cd5ce1f514d2cd5f790f8348085c78e4ff))
- Add an example Prometheus scrape config ([990357e](https://github.com/Deipedra34/PhishNet-Detector/commit/990357e65e25c5f4f9713e113e1f4f6d09b7949c))
- Document --metrics-require-auth and the tradeoff it represents ([df87005](https://github.com/Deipedra34/PhishNet-Detector/commit/df870057815e478e84bb0dc802cefd66088edec0))
- Add example PromQL queries for the PhishNet metrics ([60771b1](https://github.com/Deipedra34/PhishNet-Detector/commit/60771b18f82a5b8bf4e8355b7a4bf23fed176c81))
- Explain which process reports which metrics ([1191361](https://github.com/Deipedra34/PhishNet-Detector/commit/1191361c8f93d175b29cb97caa62cfa5018a9b86))
- Add an example Prometheus configuration file ([4eb562b](https://github.com/Deipedra34/PhishNet-Detector/commit/4eb562b864bb9a3c4ef7259cd4c82e2c201da5b9))
- Add a starter Grafana dashboard with scans over time by risk level ([27148c4](https://github.com/Deipedra34/PhishNet-Detector/commit/27148c4f8d99e3cf386dffd4dcdd987d2f4a0c68))
- Add a scan latency percentiles panel to the Grafana dashboard ([5918408](https://github.com/Deipedra34/PhishNet-Detector/commit/5918408bd7abe735f2b2976a4e976170e03bbb80))
- Add an API request rate panel to the Grafana dashboard ([ba32913](https://github.com/Deipedra34/PhishNet-Detector/commit/ba32913a434d37e604e78b983096c9503f8f1cb7))
- Add a threat feed match rate panel to the Grafana dashboard ([2614b18](https://github.com/Deipedra34/PhishNet-Detector/commit/2614b180418c792a787eb4ab8dd1a6f541b8a92f))
- Add rate limit and plugin failure panels to the Grafana dashboard ([98984c1](https://github.com/Deipedra34/PhishNet-Detector/commit/98984c15a6f133d8842aece04b008c5f3f065c5f))
- Add Grafana dashboard import steps to the README ([d2f55e8](https://github.com/Deipedra34/PhishNet-Detector/commit/d2f55e84fbb2457d948f003f0100befad35a4d19))
- Add /metrics and --metrics-require-auth to the REST API reference ([1cb8c64](https://github.com/Deipedra34/PhishNet-Detector/commit/1cb8c64291e5cbbfded5eeebfd86ee8883ddbc88))

### Tests

- Cover the metrics registry's content type and instances ([c0a7b08](https://github.com/Deipedra34/PhishNet-Detector/commit/c0a7b08222b278a7c0899e9cabeb91878eebe79c))
- Verify scans are counted by type and risk level ([a2e6db7](https://github.com/Deipedra34/PhishNet-Detector/commit/a2e6db75960b0721c045c5838430e55402e138f2))
- Verify scan durations fill the histogram buckets ([a99ce20](https://github.com/Deipedra34/PhishNet-Detector/commit/a99ce2022ca97edd3fbb752d58a921827b7a9da0))
- Verify API requests are counted by endpoint and status ([301a71f](https://github.com/Deipedra34/PhishNet-Detector/commit/301a71fe7f65cb01c0e5e795dcfff74237d4cad1))
- Verify threat feed matches are counted by feed ([224f7ce](https://github.com/Deipedra34/PhishNet-Detector/commit/224f7ce395094ab798c52fa93e784185adfc4427))
- Verify plugin evaluations and failures are counted by plugin ([ae0fbc7](https://github.com/Deipedra34/PhishNet-Detector/commit/ae0fbc7b19b0c078f16a057c232fdd094fef1ae8))
- Verify rate limit rejections are counted ([220fb8e](https://github.com/Deipedra34/PhishNet-Detector/commit/220fb8ede5dce0d83d290a15c93160bece9251c0))
- Verify GET /metrics serves the Prometheus text format without a key ([ca5ec00](https://github.com/Deipedra34/PhishNet-Detector/commit/ca5ec009cb8f2a7c7980e99f43d8f35b59b1fff3))
- Verify URL scans increment the scan counter for their risk level ([cda477e](https://github.com/Deipedra34/PhishNet-Detector/commit/cda477e130ddf6a46e0124c84fd01ae5ae2c0706))
- Verify email scans increment the scan counter ([7149372](https://github.com/Deipedra34/PhishNet-Detector/commit/71493726d8fb824e2e1f2f3d171e8dcd127b848b))
- Verify every scan is timed and rejected requests are not counted ([d89a768](https://github.com/Deipedra34/PhishNet-Detector/commit/d89a768e9f05b7a9d1d09cccdb4576cd307b7a16))
- Verify API requests are counted by endpoint and status over HTTP ([b4df8a6](https://github.com/Deipedra34/PhishNet-Detector/commit/b4df8a6652395017bd0969efd7e7c5a4e1243aef))
- Verify unknown API paths share one endpoint label ([b41ae88](https://github.com/Deipedra34/PhishNet-Detector/commit/b41ae8870bca51aebec5474646326571784acf15))
- Verify rate limit rejections are counted ([615d8ff](https://github.com/Deipedra34/PhishNet-Detector/commit/615d8fff38a1ddb71861d8c23b680942d1f4e648))
- Verify threat feed matches are counted once per listing feed ([3594fe0](https://github.com/Deipedra34/PhishNet-Detector/commit/3594fe0d446e0aeff75009a2704facfd9e1bd096))
- Verify plugin evaluations and failures are counted per plugin ([3b876d1](https://github.com/Deipedra34/PhishNet-Detector/commit/3b876d118b31f760a5cb491fde5d5a27141b7339))
- Verify plugin timeouts count as failures ([c67a572](https://github.com/Deipedra34/PhishNet-Detector/commit/c67a57285483fbe4b3b5d2613fb97bcc102daafa))
- Verify GET /metrics requires the API key when asked to ([e7adc14](https://github.com/Deipedra34/PhishNet-Detector/commit/e7adc14215d159ede19f01077bf34e6819294613))
- Verify serve keeps /metrics open unless --metrics-require-auth is given ([9110f16](https://github.com/Deipedra34/PhishNet-Detector/commit/9110f16618a2c5e59c879ae10da72b8fddd1a601))
- Verify --metrics-require-auth is refused together with --no-auth ([6d96c50](https://github.com/Deipedra34/PhishNet-Detector/commit/6d96c5080eda3ea4b9aee93e193fac1335bed1bb))
- Verify GET /metrics is still served alongside the web dashboard ([82ce528](https://github.com/Deipedra34/PhishNet-Detector/commit/82ce528fddc6a2f32fd9d3d69857da8d11ccdda0))

### Build & CI

- Add the Prometheus metrics core library ([bea873c](https://github.com/Deipedra34/PhishNet-Detector/commit/bea873c99dae5bd2904514c2562960d0427fae30))
- Add the Prometheus text exposition format writer ([5c1fa03](https://github.com/Deipedra34/PhishNet-Detector/commit/5c1fa039d95581f1ebafac1d10764a713641489b))

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v3.5.0...v3.6.0

## [3.5.0] - 2026-12-23

### Features

- Define ScoringPlugin interface and ScanContext/PluginResult types ([58278c4](https://github.com/Deipedra34/PhishNet-Detector/commit/58278c4bc2153b6863d719874f24f5f501a4654b))
- Add plugin discovery and loading via ServiceLoader ([df12f93](https://github.com/Deipedra34/PhishNet-Detector/commit/df12f93272ed9d254e914caa454b2a7a715f495e))
- Add per-plugin classloader isolation ([857125b](https://github.com/Deipedra34/PhishNet-Detector/commit/857125b41a8e32b6039185991d32dbf3b1aadb6e))
- Add plugin evaluation timeout and graceful failure handling ([a24ae1e](https://github.com/Deipedra34/PhishNet-Detector/commit/a24ae1e6b5e6116db8ddbbf4f6bfae6cc3161f6b))
- Integrate plugin score contributions into scoring engine output ([4222fee](https://github.com/Deipedra34/PhishNet-Detector/commit/4222fee35fcf3e6559b3b34f0251c6105d35b4d1))
- Add --no-plugins flag and phishnet plugins list subcommand ([bb69067](https://github.com/Deipedra34/PhishNet-Detector/commit/bb69067cfc242f13aa5ff7298a9d56aa741d389b))

### Documentation

- Add example plugin with build/install instructions ([a9d161a](https://github.com/Deipedra34/PhishNet-Detector/commit/a9d161a2cc2b4caf9c5d7d596fdd7cb516233614))
- Add Plugin Architecture section to README ([827d04c](https://github.com/Deipedra34/PhishNet-Detector/commit/827d04c2e2b1b9806e3ab4c89dbb5546ef79634b))

### Tests

- Ignore the JDK process reaper thread in the queue worker resource check ([ffdd588](https://github.com/Deipedra34/PhishNet-Detector/commit/ffdd58801e59af4befd95f22d768f7373ee7528e))
- Add plugin loading, timeout, and failure-handling tests ([040cb27](https://github.com/Deipedra34/PhishNet-Detector/commit/040cb27e496fc03187dd210e98911113492e8a2c))

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v3.4.0...v3.5.0

## [3.3.0] - 2026-12-15

### Documentation

- Add CHANGELOG.md with the full release history ([0b43a64](https://github.com/Deipedra34/PhishNet-Detector/commit/0b43a643c9203812ce9da6ed1bfb4f1b96df2dbf))
- Add CONTRIBUTING.md with the commit message convention ([9143b6f](https://github.com/Deipedra34/PhishNet-Detector/commit/9143b6fe40728685ceee794f294d49d123ed4815))
- Add a Changelog section to the README ([1c60e6d](https://github.com/Deipedra34/PhishNet-Detector/commit/1c60e6d9552f8e9ce510b0f772c53a41b6ca4c5c))

### Build & CI

- Add git-cliff configuration for changelog generation ([e2de905](https://github.com/Deipedra34/PhishNet-Detector/commit/e2de9053489da66794af6d31d034af1a1f813add))
- Generate this version's changelog with git-cliff in the release workflow ([cd333de](https://github.com/Deipedra34/PhishNet-Detector/commit/cd333de2383b10dded4fc3f66c305929cb948ecd))
- Use the generated changelog as the GitHub Release body ([693de1c](https://github.com/Deipedra34/PhishNet-Detector/commit/693de1ce4999ba07048e4e9d5c3950fe54ab699c))
- Commit the new changelog section back to main after each release ([0d61d50](https://github.com/Deipedra34/PhishNet-Detector/commit/0d61d5046b0757863561ddb821c8ade34d8624ec))

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v3.2.0...v3.3.0

## [3.2.0] - 2026-12-07

### Performance

- `--batch` with scan history is about 80 times faster (10,000 URLs: 82.6 s before, 1.0 s after): database rows are written in transactions of up to 500 rows instead of opening a connection and committing a transaction per row. The rows themselves are unchanged.
- The scan itself takes about a quarter less CPU time: the typosquatting check no longer recompiles a regular expression or re-lowercases the brand list for every URL.
- Startup for lean scans is about a quarter faster: the JSON libraries load only when a run writes JSON or the history database, and `--no-threat-feeds` no longer creates the threat feed service at all.
- Threads that meet a new top-level domain at the same time now share one IANA WHOIS referral lookup instead of each sending their own (domain results were already cached per batch).

### Security

- Updated jackson-databind to 2.21.9, angus-mail to 2.0.5, and the Kotlin runtime to 2.4.21, fixing known vulnerabilities (including CVE-2026-54512, CVE-2026-54513, CVE-2025-7962, and CVE-2026-53914).
- Updated the web dashboard's React Router (7), Vite (8), and Vitest (5) to fix `npm audit` advisories. Building the dashboard now needs Node.js 22.22+, 24.15+, or 26+.

### Tests

- A benchmark harness (`mvn test -Dgroups=benchmark -DexcludedGroups=none`) for batch throughput, WHOIS-bound batches, peak memory, and startup time.
- Golden-output regression tests that pin reports, JSON, history rows, domain-age scoring, and ML features to their pre-optimization output, so no optimization can change a result.
- A long-running queue worker check for leaked connections, threads, file handles, and heap. No leak was found.

### Build & CI

- The OWASP Dependency-Check scan reads the NVD's public data feeds and no longer needs an NVD API key.

### Documentation

- `PERFORMANCE.md` with the baseline and the before/after numbers, and how to run the benchmarks.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v3.1.0...v3.2.0

## [3.1.0] - 2026-11-29

### Build & CI

- Dependabot opens weekly update pull requests for the Maven dependencies, the dashboard's npm packages, and GitHub Actions, with minor and patch updates grouped.
- A new Security Scan workflow runs on every push and pull request to `main` and weekly: OWASP Dependency-Check for the Java dependencies, `npm audit` for the dashboard, and CodeQL for the Java and JavaScript code. Findings appear in the repository's Security tab, and each scan's report is kept as a workflow artifact.

### Documentation

- `SECURITY.md` with how to report a vulnerability, and a Security section in the README.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v3.0.0...v3.1.0

## [3.0.0] - 2026-11-25

### Features

- English and Turkish everywhere:
  - CLI: `--lang en|tr`, defaulting to the system language and falling back to English. Help text, labels, and messages are all translated.
  - REST API: the `Accept-Language` header picks the language of error messages and human-readable text; JSON field names and values stay the same.
  - Web dashboard: a language switcher in the header, remembered between visits.
  - Browser extension: follows the browser's language, with a manual override in its settings.

English stays the default, so existing scripts and integrations are unaffected; scanning, scoring, history, threat feeds, authentication, and rate limiting work exactly as before.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.9.0...v3.0.0

## [2.9.0] - 2026-11-21

### Security

- The REST API (`phishnet serve`) now requires an API key in the `X-API-Key` header on every endpoint except `/api/health`. A key is generated and printed on first start; `--regenerate-key` replaces it, and `--no-auth` turns authentication off for local development.
- Scan requests are rate limited per client (configurable requests per minute), answering `429 Too Many Requests` with a `Retry-After` header.
- The browser extension and the web dashboard ask for the API key and send it with every request.

When upgrading, copy the key printed on the first `serve` start (or regenerate one) into the extension's and the dashboard's settings.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.8.0...v2.9.0

## [2.8.0] - 2026-11-16

### Features

- A web dashboard (React + Vite), served by `phishnet serve` on the same port as the API:
  - Scan: check a URL or an email and see the score, risk level, signals, domain age, ML confidence, and threat feed matches.
  - History: browse, search, and filter past scans, with pagination.
  - Stats and Feeds: scan totals, the most frequently flagged domains, and threat feed cache freshness.
- New read-only API endpoints for it: `GET /api/history`, `GET /api/history/stats`, and `GET /api/feeds/status`.
- The Docker image includes the built dashboard.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.7.0...v2.8.0

## [2.7.0] - 2026-11-10

### Features

- Threat intelligence feeds: scanned URLs and domains are checked against OpenPhish and, with an API key, PhishTank. A match is a high-confidence signal, shown as "Known phishing URL (OpenPhish)" or "(PhishTank)".
- Feeds are cached locally and refreshed hourly by default; a slow or failed download falls back to the cached copy and never blocks a scan.
- `phishnet feeds update` forces a refresh, `phishnet feeds status` shows each feed's freshness and entry count, and `--no-threat-feeds` turns the feeds off.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.6.0...v2.7.0

## [2.6.0] - 2026-11-04

### Features

- `--batch` scans on several threads (`--threads <n>`, one per CPU core by default), with thread-safe history writes and an accurate progress bar.
- Distributed scanning through Redis: `phishnet queue produce --file <urls.txt>` queues scan jobs, and any number of `phishnet queue worker` processes, on one machine or many, scan them and record the results. Redis is only needed for the `queue` commands.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.5.0...v2.6.0

## [2.5.0] - 2026-10-29

### Features

- `phishnet monitor` watches a mailbox over IMAP (or POP3) and scans new mail as it arrives, using IMAP IDLE where the server supports it and polling otherwise. Messages are scored exactly like `.eml` files and recorded in the scan history.
- Opt-in actions for suspicious mail: `--flag-suspicious` and `--move-to-folder`. Monitoring is read-only by default.
- The password is read from a hidden prompt or an environment variable, never from the command line, and is never logged. Dropped connections are retried with backoff.

### Bug Fixes

- Closed the reader left open when parsing the ML training data CSV.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.4.0...v2.5.0

## [2.4.0] - 2026-10-25

### Features

- A Chrome/Firefox browser extension (Manifest V3, in `browser-extension/`): one click checks the current tab against your `phishnet serve` instance and shows the risk level, score, and top signals. It never scans in the background.
- The API address is set on the extension's settings page (default `http://localhost:8080`).
- The REST API allows cross-origin requests from browser extensions only.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.3.0...v2.4.0

## [2.3.0] - 2026-10-19

### Features

- An experimental machine learning layer: a logistic regression model, trained on a bundled example dataset, adds an "ML Confidence" line (how phishing-like a URL looks) next to the rule-based risk score, which stays the authoritative one.
- `phishnet model train` retrains the model (from the bundled dataset or your own CSV), `phishnet model info` shows it, `--model` picks the model file, and `--no-ml` turns the layer off.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.2.0...v2.3.0

## [2.2.0] - 2026-10-15

### Features

- Every scan, from the CLI or the REST API, is also recorded in a local SQLite database, alongside the CSV history.
- `phishnet history` queries it: `list` shows recent scans, `search` filters by target text (`--target`) or risk level (`--risk`), and `stats` shows totals and the most frequently flagged domains.
- `--no-history-db` skips the database for a run. It's created automatically on first use.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.1.1...v2.2.0

## [2.1.1] - 2026-10-11

### Build & CI

- The Docker image is published to GitHub Container Registry on every version tag; publishing to Docker Hub is optional and only happens when its credentials are configured.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.1.0...v2.1.1

## [2.1.0] - 2026-10-11

### Features

- A Docker image: a multi-stage build producing a small JRE-based image that runs as a non-root user. Both scan mode and `serve` mode work in the container.

### Build & CI

- A workflow that builds the image and publishes it on every version tag, tagged with the version and `latest`.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.0.1...v2.1.0

## [2.0.1] - 2026-10-07

### Tests

- Made the API request size limit tests deterministic on Linux.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v2.0.0...v2.0.1

## [2.0.0] - 2026-10-07

### Features

- `phishnet serve` runs PhishNet Detector as a REST API server (Javalin):
  - `POST /api/scan/url` scans a URL and returns the score, risk level, signals, and domain age as JSON.
  - `POST /api/scan/email` does the same for an email, uploaded as an `.eml` file or sent as raw text.
  - `GET /api/health` for uptime checks.
- `--port` sets the port (default 8080). The API uses the same scanning and scoring engine as the CLI, so results always match.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v1.9.0...v2.0.0

## [1.9.0] - 2026-10-02

### Build & CI

- A CI workflow runs the full test suite, with JaCoCo coverage, on every push and pull request.
- A release workflow builds and tests every pushed version tag and publishes a GitHub Release with `phishnet.jar` attached.
- A CI status badge in the README.

### Bug Fixes

- Fixed the copyright line formatting in LICENSE.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v1.8.0...v1.9.0

## [1.8.0] - 2026-09-24

### Features

- Live WHOIS domain age lookup: each scanned domain's registration age is looked up and shown in normal and verbose output, the CSV history, and the HTML report.
- Domain age is a new scoring signal: domains registered less than 30 days ago score high, 30 to 180 days medium; the weights are configurable.
- `--no-whois` skips the lookup, for offline scans, faster batches, or CI. A failed or timed-out lookup (5 seconds at most) counts as "unknown" and doesn't affect the score.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v1.7.0...v1.8.0

## [1.7.0] - 2026-09-20

### Features

- `--html-report <path>` writes a self-contained HTML report: a summary of the run and a results table sorted from HIGH to LOW risk. Works for single scans and `--batch` (one report per run). A failure to write it only prints a warning.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v1.6.0...v1.7.0

## [1.6.0] - 2026-09-16

### Features

- A live progress bar during `--batch` scans (count, bar, elapsed time). It's suppressed with `--quiet`, written to stderr with `--json`, plain ASCII with `--no-color`, and off when output isn't a terminal.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v1.5.0...v1.6.0

## [1.5.0] - 2026-09-13

### Tests

- Much broader test coverage focused on edge cases: empty and malformed input, very long URLs, Unicode and punycode domains (including homograph attacks), malformed `.eml` files, and scoring threshold boundaries.
- JaCoCo coverage reports from `mvn test`.

### Documentation

- A Testing section in the README.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v1.4.0...v1.5.0

## [1.4.0] - 2026-09-10

### Features

- A much larger list of known brands (banking, tech, crypto, shipping, and Turkish services) and suspicious TLDs, both kept in the YAML config for easy tuning.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v1.3.0...v1.4.0

## [1.3.0] - 2026-09-10

### Features

- Every scan appends a row to a CSV history file (time, target, type, score, risk level, signals); batch scans write as they go. `--history-file <path>` changes the file and `--no-history` turns it off.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v1.2.0...v1.3.0

## [1.2.0] - 2026-09-10

### Refactoring

- Command-line parsing moved to picocli: a generated, well-organized `--help`, `--version` reporting the real project version, and `--verbose`/`--quiet` enforced as mutually exclusive.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v1.1.0...v1.2.0

## [1.1.0] - 2026-09-10

### Features

- `--verbose` (`-v`) shows each analyzer's reasoning; `--quiet` (`-q`) prints one machine-parsable line, with an exit code that reflects the risk.
- Colored output by risk level (red, yellow, green), turned off by `--no-color`, the `NO_COLOR` environment variable, or output that isn't a terminal.

**Full Changelog**: https://github.com/Deipedra34/PhishNet-Detector/compare/v1.0.0...v1.1.0

## [1.0.0] - 2026-09-10

### Features

- First release: a Java command-line tool that detects phishing links and emails.
- URL analysis: homograph and punycode domains, typosquatting, URL shorteners, suspicious TLDs, IP addresses instead of domains, and obfuscated URLs.
- Email analysis of `.eml` files: urgency language, sender spoofing, and every embedded link.
- SSL/TLS certificate checks.
- A weighted 0-100 risk score with a Low/Medium/High label and a recommendation.
- `--url`, `--email`, `--batch`, and `--json` modes; brands, keywords, TLDs, and scoring weights in a YAML config.
