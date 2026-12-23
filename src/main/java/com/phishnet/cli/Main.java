package com.phishnet.cli;

import com.phishnet.analyzer.DomainAgeChecker;
import com.phishnet.analyzer.EmailAnalyzer;
import com.phishnet.analyzer.SocketWhoisClient;
import com.phishnet.analyzer.UrlAnalyzer;
import com.phishnet.analyzer.WhoisClient;
import com.phishnet.batch.ParallelScanner;
import com.phishnet.batch.UrlScanner;
import com.phishnet.feeds.ThreatFeedIndex;
import com.phishnet.feeds.ThreatFeedService;
import com.phishnet.feeds.ThreatFeedSettings;
import com.phishnet.history.HistoryDatabase;
import com.phishnet.i18n.Messages;
import com.phishnet.ml.MlPrediction;
import com.phishnet.ml.MlScorer;
import com.phishnet.model.DomainAgeResult;
import com.phishnet.model.EmailAnalysisResult;
import com.phishnet.model.PhishNetConfig;
import com.phishnet.model.RiskLevel;
import com.phishnet.model.RiskScore;
import com.phishnet.model.Signal;
import com.phishnet.model.UrlAnalysisResult;
import com.phishnet.plugin.PluginLoader;
import com.phishnet.plugin.PluginRunner;
import com.phishnet.plugin.PluginScoring;
import com.phishnet.plugin.PluginSet;
import com.phishnet.scoring.RiskScorer;
import com.phishnet.util.ColorSupport;
import com.phishnet.util.ConfigLoader;
import picocli.CommandLine;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.IVersionProvider;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Spec;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.Callable;
import java.util.function.Function;

/**
 * Command-line entry point for PhishNet Detector, built on
 * <a href="https://picocli.info">picocli</a>. Run {@code phishnet --help} for
 * full usage, or see the README's Usage section.
 */
@Command(
        name = "phishnet",
        resourceBundle = Main.MESSAGES_BUNDLE,
        mixinStandardHelpOptions = true,
        versionProvider = Main.VersionProvider.class,
        sortOptions = false,
        descriptionHeading = "%n")
public final class Main implements Callable<Integer> {

    // --- input options ------------------------------------------------------

    // A required ArgGroup must sit at the top level (not nested inside an optional
    // parent group) for picocli to actually enforce its multiplicity - nested inside
    // an optional group, "exactly one of url/email/batch" would only be checked once
    // *some* option in the parent was already given, letting a bare "--config foo"
    // slip through with none of url/email/batch set. --config is therefore a plain,
    // ungrouped option instead of sharing this group.
    // Not final - picocli sets this field reflectively when binding parsed values,
    // and a final field there triggers a JVM "restricted method" warning on every run.
    @ArgGroup(exclusive = true, multiplicity = "1", headingKey = "phishnet.group.url")
    private ModeOptions mode = new ModeOptions();

    private static final class ModeOptions {
        @Option(names = "--url", paramLabel = "<url>")
        private String url;

        @Option(names = "--email", paramLabel = "<file.eml>")
        private String emailPath;

        @Option(names = "--batch", paramLabel = "<file>")
        private String batchPath;
    }

    @Option(names = "--config", paramLabel = "<path>")
    private String configPath;

    // --- output options ------------------------------------------------------

    @ArgGroup(exclusive = false, multiplicity = "0..1", headingKey = "phishnet.group.json")
    private OutputOptions output = new OutputOptions();

    private static final class OutputOptions {
        @Option(names = "--json")
        private boolean json;

        @Option(names = "--no-color")
        private boolean noColor;
    }

    // Kept as its own top-level group (rather than nested inside OutputOptions) so a
    // --verbose/--quiet conflict gets picocli's plain "these are mutually exclusive"
    // message instead of a confusing one that quotes the enclosing group's full synopsis.
    @ArgGroup(exclusive = true, multiplicity = "0..1", heading = "%n")
    private VerbosityOptions verbosity = new VerbosityOptions();

    private static final class VerbosityOptions {
        @Option(names = {"--verbose", "-v"})
        private boolean verbose;

        @Option(names = {"--quiet", "-q"})
        private boolean quiet;
    }

    // --- history options ----------------------------------------------------

    // Scan history logging is a side effect of scanning, independent of the output
    // options above - a --json or --quiet run still appends its rows. Kept in a
    // non-exclusive group only so the flags get their own labeled --help section.
    // The CSV file and the SQLite database are independent: each has its own
    // location and "off" switch.
    @ArgGroup(exclusive = false, multiplicity = "0..1", headingKey = "phishnet.group.history-file")
    private HistoryOptions history = new HistoryOptions();

    private static final class HistoryOptions {
        @Option(names = "--history-file", paramLabel = "<path>")
        private String file;

        @Option(names = "--no-history")
        private boolean disabled;

        @Option(names = "--history-db", paramLabel = "<path>")
        private String databaseFile;

        @Option(names = "--no-history-db")
        private boolean databaseDisabled;
    }

    /** Default scan-history CSV, relative to the current working directory. */
    private static final Path DEFAULT_HISTORY_FILE = Path.of("phishnet-history.csv");

    // --- HTML report option --------------------------------------------------

    @ArgGroup(exclusive = false, multiplicity = "0..1", headingKey = "phishnet.group.html-report")
    private ReportOptions report = new ReportOptions();

    private static final class ReportOptions {
        @Option(names = "--html-report", paramLabel = "<path>")
        private String htmlReportPath;
    }

    // --- network options -----------------------------------------------------

    @ArgGroup(exclusive = false, multiplicity = "0..1", headingKey = "phishnet.group.no-whois")
    private NetworkOptions network = new NetworkOptions();

    private static final class NetworkOptions {
        @Option(names = "--no-whois")
        private boolean noWhois;

        @Option(names = "--no-threat-feeds")
        private boolean noThreatFeeds;
    }

    // --- batch options ---------------------------------------------------------

    @ArgGroup(exclusive = false, multiplicity = "0..1", headingKey = "phishnet.group.threads")
    private BatchOptions batch = new BatchOptions();

    private static final class BatchOptions {
        @Option(names = "--threads", paramLabel = "<n>")
        private Integer threads;
    }

    // --- machine learning options ---------------------------------------------

    @ArgGroup(exclusive = false, multiplicity = "0..1", headingKey = "phishnet.group.no-ml")
    private MlOptions ml = new MlOptions();

    private static final class MlOptions {
        @Option(names = "--no-ml")
        private boolean disabled;

        @Option(names = "--model", paramLabel = "<path>")
        private String modelFile;
    }

    // --- plugin options ---------------------------------------------------------

    @ArgGroup(exclusive = false, multiplicity = "0..1", headingKey = "phishnet.group.no-plugins")
    private PluginOptions pluginOptions = new PluginOptions();

    private static final class PluginOptions {
        @Option(names = "--no-plugins")
        private boolean disabled;

        @Option(names = "--plugins-dir", paramLabel = "<path>")
        private String directory;

        @Option(names = "--plugin-timeout", paramLabel = "<ms>")
        private Integer timeoutMillis;
    }

    /** The range --plugin-timeout accepts, in milliseconds. */
    static final int MIN_PLUGIN_TIMEOUT_MILLIS = 10;
    static final int MAX_PLUGIN_TIMEOUT_MILLIS = 60_000;

    // -h/--help and -V/--version are handled automatically via mixinStandardHelpOptions.

    @Spec
    private CommandSpec spec;

    private PrintStream out;
    private PrintStream err;
    private WhoisClient whoisClient;
    private Function<ThreatFeedSettings, ThreatFeedService> threatFeeds;

    private Main() {
    }

    public static void main(String[] args) {
        // System.out doesn't default to UTF-8 on every platform (notably Windows consoles),
        // and this CLI prints Unicode symbols (✓ ⚠ ✗) - force it explicitly so they render
        // correctly instead of turning into mojibake.
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        PrintStream err = new PrintStream(System.err, true, StandardCharsets.UTF_8);
        int exitCode = run(args, out, err);
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    /** Runs against injected streams and returns an exit code - never calls System.exit itself, so it's testable. */
    static int run(String[] args, PrintStream out, PrintStream err) {
        return run(args, out, err, new SocketWhoisClient(), ThreatFeedService::live);
    }

    /**
     * Same as {@link #run(String[], PrintStream, PrintStream)}, with the WHOIS transport
     * swapped out (for tests). Threat feeds are offline here - no downloads, no cache
     * in the home directory - so a test's result never depends on today's feeds.
     */
    static int run(String[] args, PrintStream out, PrintStream err, WhoisClient whoisClient) {
        return run(args, out, err, whoisClient, ThreatFeedService::offline);
    }

    /**
     * Same as {@link #run(String[], PrintStream, PrintStream, WhoisClient)}, with the
     * threat feed service built by {@code threatFeeds} from the config's feed settings
     * (for tests that serve canned feeds).
     */
    static int run(String[] rawArgs, PrintStream out, PrintStream err, WhoisClient whoisClient,
                   Function<ThreatFeedSettings, ThreatFeedService> threatFeeds) {
        // The language comes first: every command's help and output depends on it.
        LanguageOption.Selection language = LanguageOption.select(rawArgs, Locale.getDefault());
        Messages.setCurrent(language.messages());
        if (language.unsupportedValue() != null) {
            err.println(Messages.english().get("cli.lang.unsupported", language.unsupportedValue(),
                    String.join(", ", Messages.LANGUAGES)));
        }
        String[] args = language.remainingArgs();

        // "serve" is dispatched here instead of being registered as a picocli subcommand:
        // picocli would still enforce this command's required --url/--email/--batch group
        // for "phishnet serve", and relaxing that group would change normal CLI parsing.
        if (args.length > 0 && args[0].equals(SERVE_COMMAND)) {
            ServeCommand serve = new ServeCommand(out, err, whoisClient, threatFeeds);
            return execute(new CommandLine(serve), Arrays.copyOfRange(args, 1, args.length), out, err);
        }
        // Same reasoning for "history", which takes no scan input at all.
        if (args.length > 0 && args[0].equals(HISTORY_COMMAND)) {
            return execute(HistoryCommand.commandLine(out, err), Arrays.copyOfRange(args, 1, args.length), out, err);
        }
        // ...and for "model", which manages the ML layer's model file.
        if (args.length > 0 && args[0].equals(MODEL_COMMAND)) {
            return execute(ModelCommand.commandLine(out, err), Arrays.copyOfRange(args, 1, args.length), out, err);
        }
        // ...and for "queue", the optional Redis-based distributed mode.
        if (args.length > 0 && args[0].equals(QUEUE_COMMAND)) {
            return execute(QueueCommand.commandLine(out, err, whoisClient),
                    Arrays.copyOfRange(args, 1, args.length), out, err);
        }
        // ...and for "feeds", which manages the cached threat intelligence feeds.
        if (args.length > 0 && args[0].equals(FEEDS_COMMAND)) {
            return execute(FeedsCommand.commandLine(out, err, threatFeeds),
                    Arrays.copyOfRange(args, 1, args.length), out, err);
        }
        // ...and for "plugins", which lists the installed scoring plugins.
        if (args.length > 0 && args[0].equals(PLUGINS_COMMAND)) {
            return execute(PluginsCommand.commandLine(out), Arrays.copyOfRange(args, 1, args.length), out, err);
        }
        // ...and for "monitor", which watches a mailbox instead of scanning given input.
        if (args.length > 0 && args[0].equals(MONITOR_COMMAND)) {
            String[] monitorArgs = Arrays.copyOfRange(args, 1, args.length);
            String passwordError = MonitorCommand.passwordValueError(monitorArgs);
            if (passwordError != null) {
                err.println(Messages.text("cli.error", passwordError));
                return 2;
            }
            return execute(monitorCommandLine(new MonitorCommand(out, err)), monitorArgs, out, err);
        }

        Main app = new Main();
        app.out = out;
        app.err = err;
        app.whoisClient = whoisClient;
        app.threatFeeds = threatFeeds;
        return execute(new CommandLine(app), args, out, err);
    }

    /** Resource bundle holding every command's help text (and the CLI's other user-facing text). */
    static final String MESSAGES_BUNDLE = Messages.BUNDLE;

    /** First argument that switches from a one-off scan to running the REST API server. */
    static final String SERVE_COMMAND = "serve";

    /** First argument that switches from a one-off scan to querying the scan history database. */
    static final String HISTORY_COMMAND = "history";

    /** First argument that switches from a one-off scan to training/inspecting the ML model. */
    static final String MODEL_COMMAND = "model";

    /** First argument that switches to the Redis-based distributed scanning commands. */
    static final String QUEUE_COMMAND = "queue";

    /** First argument that switches from a one-off scan to managing the threat intelligence feeds. */
    static final String FEEDS_COMMAND = "feeds";

    /** First argument that switches from a one-off scan to listing the installed scoring plugins. */
    static final String PLUGINS_COMMAND = "plugins";

    /** First argument that switches from a one-off scan to watching a mailbox for new mail. */
    static final String MONITOR_COMMAND = "monitor";

    /** The {@code monitor} command, accepting "--protocol pop3" / "--act-on high" in any case. */
    static CommandLine monitorCommandLine(MonitorCommand command) {
        CommandLine cmd = new CommandLine(command).setCaseInsensitiveEnumValuesAllowed(true);
        MonitorCommand.localizePasswordPrompt(cmd.getCommandSpec());
        return cmd;
    }

    /** Applies the shared stream/color/error-handling setup, then parses and runs {@code cmd}. */
    private static int execute(CommandLine cmd, String[] args, PrintStream out, PrintStream err) {
        cmd.setOut(new PrintWriter(out, true, StandardCharsets.UTF_8));
        cmd.setErr(new PrintWriter(err, true, StandardCharsets.UTF_8));
        // Help text in the run's language (subcommands included); English for any key it lacks.
        LanguageOption.addTo(cmd);
        cmd.setResourceBundle(Messages.current().bundle());

        // Same --no-color / NO_COLOR / non-TTY rules as the risk-level colors (AnsiColor/ColorSupport),
        // applied here too so picocli's own help/version ANSI styling doesn't disagree with them.
        // --no-color itself is scanned for directly since parsing hasn't happened yet at this point.
        boolean colorEnabled = ColorSupport.isEnabled(Arrays.asList(args).contains("--no-color"));
        cmd.setColorScheme(CommandLine.Help.defaultColorScheme(
                colorEnabled ? CommandLine.Help.Ansi.ON : CommandLine.Help.Ansi.OFF));

        cmd.setParameterExceptionHandler((ParameterException ex, String[] cmdArgs) -> {
            PrintWriter errWriter = ex.getCommandLine().getErr();
            // Some picocli exceptions (e.g. a required ArgGroup violation) already bake an
            // English "Error: " prefix into getMessage(); replace it rather than doubling it up.
            String message = ex.getMessage();
            errWriter.println(Messages.text("cli.error",
                    message.startsWith("Error: ") ? message.substring("Error: ".length()) : message));
            errWriter.println();
            ex.getCommandLine().usage(errWriter, ex.getCommandLine().getColorScheme());
            return ex.getCommandLine().getCommandSpec().exitCodeOnInvalidInput();
        });

        return cmd.execute(args);
    }

    @Override
    public Integer call() {
        if (batch.threads != null && (batch.threads < 1 || batch.threads > ParallelScanner.MAX_THREADS)) {
            throw new ParameterException(spec.commandLine(), Messages.text("cli.invalid.range", "--threads",
                    batch.threads, 1, ParallelScanner.MAX_THREADS));
        }
        int threads = batch.threads != null ? batch.threads : ParallelScanner.defaultThreads();
        if (pluginOptions.timeoutMillis != null && (pluginOptions.timeoutMillis < MIN_PLUGIN_TIMEOUT_MILLIS
                || pluginOptions.timeoutMillis > MAX_PLUGIN_TIMEOUT_MILLIS)) {
            throw new ParameterException(spec.commandLine(), Messages.text("cli.invalid.range", "--plugin-timeout",
                    pluginOptions.timeoutMillis, MIN_PLUGIN_TIMEOUT_MILLIS, MAX_PLUGIN_TIMEOUT_MILLIS));
        }
        Duration pluginTimeout = pluginOptions.timeoutMillis != null
                ? Duration.ofMillis(pluginOptions.timeoutMillis)
                : PluginRunner.DEFAULT_TIMEOUT;

        PhishNetConfig config;
        try {
            config = configPath != null
                    ? ConfigLoader.load(Path.of(configPath))
                    : ConfigLoader.loadDefault();
        } catch (RuntimeException e) {
            err.println(Messages.text("cli.error.config", e.getMessage()));
            return 1;
        }

        UrlAnalyzer urlAnalyzer = new UrlAnalyzer(config);
        EmailAnalyzer emailAnalyzer = new EmailAnalyzer(config, urlAnalyzer);
        RiskScorer scorer = new RiskScorer(config);
        ReportFormatter formatter = new ReportFormatter();

        // Loaded before anything is scanned. Never fails and never waits on a download
        // for longer than the configured scan wait: a feed that can't be refreshed in
        // time is used from cache, or left out if there's no cache yet. With
        // --no-threat-feeds the feed service isn't created at all: an empty index matches
        // nothing, and the verbose report lists no feeds, just as when every feed is off.
        ThreatFeedIndex feeds = network.noThreatFeeds
                ? ThreatFeedIndex.empty(List.of())
                : threatFeeds.apply(config.threatFeeds().withEnvironment(System.getenv())).loadForScan();

        OutputLevel level = outputLevel();
        boolean colorEnabled = ColorSupport.isEnabled(output.noColor);
        Reporter reporter = new Reporter(out, level, colorEnabled, feeds.statuses());

        Path historyFile = history.file != null ? Path.of(history.file) : DEFAULT_HISTORY_FILE;
        HistoryWriter historyWriter = new HistoryWriter(historyFile, !history.disabled, err);
        Path databaseFile = history.databaseFile != null
                ? Path.of(history.databaseFile)
                : HistoryDatabase.defaultPath();
        HistoryDatabase historyDb = new HistoryDatabase(databaseFile, !history.databaseDisabled, err);

        boolean htmlReportEnabled = report.htmlReportPath != null;
        Path htmlReportFile = htmlReportEnabled ? Path.of(report.htmlReportPath) : null;
        HtmlReportWriter htmlReportWriter =
                new HtmlReportWriter(htmlReportFile, htmlReportEnabled, readVersion(), err);

        // null = --no-whois: no lookups at all, every result is DomainAgeResult.skipped().
        DomainAgeChecker domainAgeChecker = network.noWhois ? null : new DomainAgeChecker(whoisClient);

        // The ML confidence only appears in the human-readable URL report, so the model
        // isn't even loaded for --no-ml, --json, --quiet, or --email runs. Loading never
        // throws: a missing model is trained on first use, a corrupt one just warns.
        boolean mlShown = !ml.disabled && !output.json && level != OutputLevel.QUIET && mode.emailPath == null;
        MlScorer mlScorer = mlShown
                ? MlScorer.open(ml.modelFile != null ? Path.of(ml.modelFile) : MlScorer.defaultPath(), config, err)
                : MlScorer.disabled();

        // Scoring plugins from the plugins directory. A plugin that can't be loaded is
        // reported and left out; the scan itself goes ahead either way. With --no-plugins
        // the directory isn't looked at at all.
        PluginSet pluginSet = loadPlugins();
        pluginSet.warnAboutFailures(err);

        try (pluginSet; PluginRunner plugins = new PluginRunner(pluginSet, pluginTimeout, err)) {
            if (mode.url != null) {
                return runUrl(mode.url, urlAnalyzer, domainAgeChecker, feeds, scorer, plugins, mlScorer, formatter,
                        reporter, historyWriter, historyDb, htmlReportWriter, output.json, out);
            } else if (mode.emailPath != null) {
                return runEmail(mode.emailPath, emailAnalyzer, feeds, scorer, plugins, formatter, reporter,
                        historyWriter, historyDb, htmlReportWriter, output.json, out);
            } else {
                ProgressListener progress = ProgressReporter.forBatch(
                        level, output.json, ColorSupport.isTty(), out, err, colorEnabled);
                return runBatch(mode.batchPath, urlAnalyzer, domainAgeChecker, feeds, scorer, plugins, mlScorer,
                        formatter, reporter, historyWriter, historyDb, htmlReportWriter, output.json, out, progress,
                        threads);
            }
        } catch (IOException e) {
            err.println(Messages.text("cli.error", e.getMessage()));
            return 1;
        }
    }

    /** The plugins to run: none for --no-plugins, else those in --plugins-dir or the default directory. */
    private PluginSet loadPlugins() {
        if (pluginOptions.disabled) {
            return PluginSet.none();
        }
        return PluginLoader.load(pluginOptions.directory != null
                ? Path.of(pluginOptions.directory)
                : PluginLoader.defaultDirectory());
    }

    /** QUIET if --quiet, VERBOSE if --verbose, NORMAL otherwise. */
    private OutputLevel outputLevel() {
        if (verbosity.quiet) {
            return OutputLevel.QUIET;
        }
        return verbosity.verbose ? OutputLevel.VERBOSE : OutputLevel.NORMAL;
    }

    private static int runUrl(String url, UrlAnalyzer urlAnalyzer, DomainAgeChecker domainAgeChecker,
                               ThreatFeedIndex feeds, RiskScorer scorer, PluginRunner plugins, MlScorer mlScorer,
                               ReportFormatter formatter, Reporter reporter, HistoryWriter historyWriter,
                               HistoryDatabase historyDb, HtmlReportWriter htmlReportWriter, boolean json,
                               PrintStream out) {
        UrlAnalysisResult result = urlAnalyzer.analyze(url);
        DomainAgeResult domainAge = domainAgeFor(result, domainAgeChecker);
        RiskScore score = new PluginScoring(scorer, plugins)
                .scoreUrl(url, result, withSignals(result.signals(), feeds.signalsFor(url)), domainAge);
        historyWriter.record(url, HistoryWriter.TargetType.URL, score, domainAge);
        historyDb.recordUrl(url, result.components(), score, domainAge);
        htmlReportWriter.write(List.of(new AnalysisEntry(url, score, HistoryWriter.TargetType.URL, domainAge)));
        if (json) {
            out.println(formatter.json(url, score));
            return 0;
        }
        MlPrediction mlPrediction = mlScorer.predict(result, domainAge).orElse(null);
        reporter.reportUrl(url, result, score, domainAge, mlPrediction);
        return exitCodeFor(reporter.level(), score.level());
    }

    private static DomainAgeResult domainAgeFor(UrlAnalysisResult result, DomainAgeChecker checker) {
        return checker == null ? DomainAgeResult.skipped() : checker.check(result.components());
    }

    /** {@code signals} with {@code extra} (threat feed signals, usually none) appended. */
    private static List<Signal> withSignals(List<Signal> signals, List<Signal> extra) {
        if (extra.isEmpty()) {
            return signals;
        }
        List<Signal> all = new ArrayList<>(signals);
        all.addAll(extra);
        return all;
    }

    private static int runEmail(String emailPath, EmailAnalyzer emailAnalyzer, ThreatFeedIndex feeds,
                                 RiskScorer scorer, PluginRunner plugins, ReportFormatter formatter, Reporter reporter,
                                 HistoryWriter historyWriter, HistoryDatabase historyDb,
                                 HtmlReportWriter htmlReportWriter, boolean json, PrintStream out) throws IOException {
        try (InputStream in = Files.newInputStream(Path.of(emailPath))) {
            EmailAnalysisResult result = emailAnalyzer.analyze(in);
            // Every link in the email is checked against the feeds; at most one feed signal in total.
            List<String> links = result.linkResults().stream().map(link -> link.components().rawUrl()).toList();
            RiskScore score = new PluginScoring(scorer, plugins)
                    .scoreEmail(emailPath, result, withSignals(result.allSignals(), feeds.signalsForAny(links)));
            historyWriter.record(emailPath, HistoryWriter.TargetType.EMAIL, score);
            historyDb.recordEmail(emailPath, result.senderAddress(), result.subject(), score);
            htmlReportWriter.write(List.of(new AnalysisEntry(emailPath, score, HistoryWriter.TargetType.EMAIL)));
            if (json) {
                String label = emailPath + " (from: " + result.senderAddress()
                        + ", subject: \"" + result.subject() + "\")";
                out.println(formatter.json(label, score));
                return 0;
            }
            reporter.reportEmail(emailPath, result, score);
            return exitCodeFor(reporter.level(), score.level());
        }
    }

    private static int runBatch(String batchPath, UrlAnalyzer urlAnalyzer, DomainAgeChecker domainAgeChecker,
                                 ThreatFeedIndex feeds, RiskScorer scorer, PluginRunner plugins, MlScorer mlScorer,
                                 ReportFormatter formatter, Reporter reporter,
                                 HistoryWriter historyWriter, HistoryDatabase historyDb,
                                 HtmlReportWriter htmlReportWriter, boolean json, PrintStream out,
                                 ProgressListener progress, int threads) throws IOException {
        List<String> lines = Files.readAllLines(Path.of(batchPath));
        List<String> urls = new ArrayList<>();
        for (String line : lines) {
            String url = line.trim();
            if (!url.isEmpty() && !url.startsWith("#")) {
                urls.add(url);
            }
        }

        int total = urls.size();
        List<AnalysisEntry> entries = new ArrayList<>();
        // Parallel to entries; an element is null where ML is off or had nothing to score.
        List<MlPrediction> mlPredictions = new ArrayList<>();
        // The scanning itself (parsing, WHOIS, scoring, ML) runs on worker threads. Everything
        // with side effects runs here on this thread: progress as each URL finishes, and history
        // and the report entries in input order - the same order a one-at-a-time scan produced.
        // One DomainAgeChecker for the whole batch: it's thread-safe, and its cache means a
        // domain that appears many times is looked up once.
        UrlScanner urlScanner =
                new UrlScanner(urlAnalyzer, result -> domainAgeFor(result, domainAgeChecker), scorer, feeds, plugins);
        // Database rows are committed in groups rather than one transaction each; the
        // shutdown hook commits what's waiting if the run is interrupted (Ctrl+C).
        HistoryDatabase.Batch historyBatch = historyDb.openBatch();
        Thread commitOnExit = new Thread(historyBatch::close, "phishnet-history-commit");
        Runtime.getRuntime().addShutdownHook(commitOnExit);
        try {
            new ParallelScanner(threads).run(urls,
                    url -> {
                        UrlScanner.Result scan = urlScanner.scan(url);
                        return new BatchItem(scan, mlScorer.predict(scan.analysis(), scan.domainAge()).orElse(null));
                    },
                    (index, item) -> {
                        // Written per item as results come in, so an interrupted batch still leaves partial history.
                        UrlScanner.Result scan = item.scan();
                        historyWriter.record(scan.url(), HistoryWriter.TargetType.URL, scan.score(), scan.domainAge());
                        historyBatch.recordUrl(scan.url(), scan.analysis().components(), scan.score(),
                                scan.domainAge());
                        entries.add(new AnalysisEntry(scan.url(), scan.score(), HistoryWriter.TargetType.URL,
                                scan.domainAge()));
                        mlPredictions.add(item.ml());
                    },
                    progress::onProgress);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(Messages.text("cli.batchInterrupted"), e);
        } finally {
            historyBatch.close();
            try {
                Runtime.getRuntime().removeShutdownHook(commitOnExit);
            } catch (IllegalStateException alreadyShuttingDown) {
                // the hook is committing right now
            }
        }
        if (total > 0) {
            progress.onComplete();
        }
        // Written once here, after the loop, covering the whole batch - unlike scan
        // history, which is deliberately written per item inside the loop above.
        htmlReportWriter.write(entries);

        if (json) {
            out.println(formatter.jsonBatch(entries));
            return 0;
        }

        for (int i = 0; i < entries.size(); i++) {
            reporter.reportBatchEntry(entries.get(i), mlPredictions.get(i));
        }
        long high = entries.stream().filter(e -> e.score().level() == RiskLevel.HIGH).count();
        long medium = entries.stream().filter(e -> e.score().level() == RiskLevel.MEDIUM).count();
        reporter.reportBatchSummary(entries.size(), high, medium);

        return (reporter.level() == OutputLevel.QUIET && high > 0) ? 1 : 0;
    }

    /** One scanned --batch URL plus its ML prediction (null when ML is off or had nothing to score). */
    private record BatchItem(UrlScanner.Result scan, MlPrediction ml) {
    }

    /** Non-quiet modes always exit 0; quiet mode exits 1 for HIGH risk so it's usable in scripts. */
    private static int exitCodeFor(OutputLevel level, RiskLevel riskLevel) {
        return (level == OutputLevel.QUIET && riskLevel == RiskLevel.HIGH) ? 1 : 0;
    }

    /** Reads the version filtered into version.properties at build time, so it always matches the pom.xml version. */
    private static String readVersion() {
        Properties props = new Properties();
        try (InputStream in = Main.class.getResourceAsStream("/version.properties")) {
            if (in != null) {
                props.load(in);
            }
        } catch (IOException e) {
            // Fall through to the "unknown" default below - a missing/unreadable
            // version.properties must never prevent a scan from running.
        }
        return props.getProperty("version", "unknown");
    }

    static final class VersionProvider implements IVersionProvider {
        @Override
        public String[] getVersion() {
            return new String[] {"phishnet " + readVersion()};
        }
    }
}
