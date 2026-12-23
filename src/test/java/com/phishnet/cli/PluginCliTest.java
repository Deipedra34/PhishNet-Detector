package com.phishnet.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishnet.analyzer.WhoisClient;
import com.phishnet.plugin.testplugins.InstantiationTrackingPlugin;
import com.phishnet.plugin.testplugins.KeywordTestPlugin;
import com.phishnet.plugin.testplugins.NegativeTestPlugin;
import com.phishnet.plugin.testplugins.NullResultTestPlugin;
import com.phishnet.plugin.testplugins.PluginJars;
import com.phishnet.plugin.testplugins.SlowTestPlugin;
import com.phishnet.plugin.testplugins.ThrowingTestPlugin;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Scoring plugins as seen from the command line: loading, output, and the plugin options. */
class PluginCliTest {

    private record Captured(int exitCode, String stdout, String stderr) {
    }

    private static final WhoisClient OFFLINE_WHOIS = (server, query, timeoutMillis) -> {
        throw new IOException("network disabled in tests");
    };

    @TempDir
    Path dir;

    private Path plugins;

    @BeforeEach
    void setUp() {
        plugins = dir.resolve("plugins");
        System.clearProperty(InstantiationTrackingPlugin.PROPERTY);
    }

    @AfterEach
    void tearDown() {
        System.clearProperty(InstantiationTrackingPlugin.PROPERTY);
    }

    /** Runs a command offline, without history or ML, and in English. */
    private static Captured run(String... args) {
        List<String> all = new ArrayList<>(Arrays.asList(args));
        boolean scan = all.contains("--url") || all.contains("--email") || all.contains("--batch");
        if (scan) {
            all.addAll(List.of("--no-whois", "--no-history", "--no-history-db", "--no-ml"));
        }
        all.addAll(List.of("--lang", "en"));
        ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
        ByteArrayOutputStream errBytes = new ByteArrayOutputStream();
        try (PrintStream out = new PrintStream(outBytes, true, StandardCharsets.UTF_8);
             PrintStream err = new PrintStream(errBytes, true, StandardCharsets.UTF_8)) {
            int code = Main.run(all.toArray(String[]::new), out, err, OFFLINE_WHOIS);
            return new Captured(code, outBytes.toString(StandardCharsets.UTF_8), errBytes.toString(StandardCharsets.UTF_8));
        }
    }

    // --- scan output -----------------------------------------------------------------

    @Test
    void aPluginFindingIsListedWithTheBuiltInSignals() throws IOException {
        PluginJars.plugin(plugins.resolve("keyword.jar"), KeywordTestPlugin.class);

        Captured result = run("--url", "http://paypa1-secure.tk/login", "--plugins-dir", plugins.toString());

        assertEquals(0, result.exitCode(), result.stderr());
        assertEquals("", result.stderr());
        assertTrue(result.stdout().contains("[suspiciousTld]"), result.stdout());
        assertTrue(result.stdout().lines().anyMatch(
                line -> line.equals("  ✗ [Plugin: KeywordTest] Mentions a watched word (+25)")), result.stdout());
        // The detail is for --verbose only.
        assertFalse(result.stdout().contains("host=paypa1-secure.tk"), result.stdout());
    }

    @Test
    void thePluginsPointsAreAddedToTheScore() throws IOException {
        Captured without = run("--url", "http://paypa1-secure.tk/login", "--quiet", "--no-plugins");
        PluginJars.plugin(plugins.resolve("keyword.jar"), KeywordTestPlugin.class);
        Captured with = run("--url", "http://paypa1-secure.tk/login", "--quiet", "--plugins-dir", plugins.toString());

        int before = Integer.parseInt(without.stdout().trim().split(" ")[1]);
        int after = Integer.parseInt(with.stdout().trim().split(" ")[1]);
        assertEquals(Math.min(100, before + 25), after, without.stdout() + " / " + with.stdout());
    }

    @Test
    void verboseOutputShowsThePluginsDetail() throws IOException {
        PluginJars.plugin(plugins.resolve("keyword.jar"), KeywordTestPlugin.class);

        Captured result = run("--url", "http://paypa1-secure.tk/login", "--verbose", "--plugins-dir", plugins.toString());

        assertTrue(result.stdout().contains(
                "[Plugin: KeywordTest] Mentions a watched word (+25) (host=paypa1-secure.tk signals=2)"), result.stdout());
    }

    @Test
    void negativePointsAreShownWithTheirSign() throws IOException {
        PluginJars.plugin(plugins.resolve("trusted.jar"), NegativeTestPlugin.class);

        Captured result = run("--url", "http://paypa1-secure.tk/", "--plugins-dir", plugins.toString());

        assertTrue(result.stdout().contains("[Plugin: TrustedHost] Host is on the allow list (-15)"), result.stdout());
    }

    @Test
    void theTurkishReportSaysEklenti() throws IOException {
        PluginJars.plugin(plugins.resolve("keyword.jar"), KeywordTestPlugin.class);
        ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
        try (PrintStream out = new PrintStream(outBytes, true, StandardCharsets.UTF_8);
             PrintStream err = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8)) {
            Main.run(new String[] {"--url", "http://example.com/login", "--plugins-dir", plugins.toString(),
                    "--lang", "tr", "--no-whois", "--no-history", "--no-history-db", "--no-ml"}, out, err, OFFLINE_WHOIS);
        }
        assertTrue(outBytes.toString(StandardCharsets.UTF_8).contains("[Eklenti: KeywordTest] Mentions a watched word (+25)"),
                outBytes.toString(StandardCharsets.UTF_8));
    }

    @Test
    void jsonOutputMarksPluginSignals() throws IOException {
        PluginJars.plugin(plugins.resolve("keyword.jar"), KeywordTestPlugin.class);

        Captured result = run("--url", "http://example.com/login", "--json", "--plugins-dir", plugins.toString());

        JsonNode json = new ObjectMapper().readTree(result.stdout());
        JsonNode signal = json.get("signals").get(json.get("signals").size() - 1);
        assertEquals("plugin:KeywordTest", signal.get("id").asText());
        assertEquals("PLUGIN", signal.get("category").asText());
        assertEquals("Mentions a watched word", signal.get("description").asText());
        assertEquals("KeywordTest", signal.get("plugin").asText());
        assertEquals(25, signal.get("points").asInt());
        assertEquals(25, json.get("score").asInt());
    }

    @Test
    void emailScansRunPluginsToo() throws IOException {
        PluginJars.plugin(plugins.resolve("keyword.jar"), KeywordTestPlugin.class);
        Path email = Path.of("src/test/resources/emails/phishing_urgency_en.eml");

        Captured result = run("--email", email.toString(), "--plugins-dir", plugins.toString());

        assertEquals(0, result.exitCode(), result.stderr());
        assertTrue(result.stdout().contains("[Plugin: KeywordTest] Mentions a watched word (+25)"), result.stdout());
    }

    @Test
    void batchScansRunPluginsOnEveryUrl() throws IOException {
        PluginJars.plugin(plugins.resolve("keyword.jar"), KeywordTestPlugin.class);
        Path batch = Files.writeString(dir.resolve("urls.txt"),
                "http://one.example.com/login\nhttp://two.example.com/home\nhttp://three.example.com/login\n");

        Captured result = run("--batch", batch.toString(), "--quiet", "--threads", "3",
                "--plugins-dir", plugins.toString());

        assertEquals(List.of(
                "LOW 25 http://one.example.com/login",
                "LOW 0 http://two.example.com/home",
                "LOW 25 http://three.example.com/login"), result.stdout().lines().toList());
    }

    @Test
    void theHtmlReportLabelsPluginSignals() throws IOException {
        PluginJars.plugin(plugins.resolve("keyword.jar"), KeywordTestPlugin.class);
        Path report = dir.resolve("report.html");

        run("--url", "http://example.com/login", "--html-report", report.toString(), "--plugins-dir", plugins.toString());

        assertTrue(Files.readString(report).contains("<strong>Plugin: KeywordTest</strong>: Mentions a watched word (+25)"));
    }

    // --- failures never break a scan ----------------------------------------------------

    @Test
    void aThrowingPluginIsReportedAndTheScanCarriesOn() throws IOException {
        PluginJars.plugin(plugins.resolve("a-throwing.jar"), ThrowingTestPlugin.class);
        PluginJars.plugin(plugins.resolve("b-keyword.jar"), KeywordTestPlugin.class);

        Captured result = run("--url", "http://example.com/login", "--quiet", "--plugins-dir", plugins.toString());

        assertEquals(0, result.exitCode());
        assertEquals("LOW 25 http://example.com/login", result.stdout().trim());
        assertTrue(result.stderr().contains("Warning: plugin ThrowingTest failed on http://example.com/login and was "
                + "skipped: IllegalStateException: boom"), result.stderr());
    }

    @Test
    void aPluginReturningNullIsReportedAndTheScanCarriesOn() throws IOException {
        PluginJars.plugin(plugins.resolve("null.jar"), NullResultTestPlugin.class);

        Captured result = run("--url", "http://example.com/login", "--quiet", "--plugins-dir", plugins.toString());

        assertEquals("LOW 0 http://example.com/login", result.stdout().trim());
        assertTrue(result.stderr().contains("plugin NullTest failed on http://example.com/login and was skipped: "
                + "evaluate() returned null"), result.stderr());
    }

    @Test
    void aPluginOverItsTimeLimitIsSkippedAndTheScanFinishesQuickly() throws IOException {
        PluginJars.plugin(plugins.resolve("a-slow.jar"), SlowTestPlugin.class);
        PluginJars.plugin(plugins.resolve("b-keyword.jar"), KeywordTestPlugin.class);

        long start = System.nanoTime();
        Captured result = run("--url", "http://example.com/login", "--quiet", "--plugin-timeout", "150",
                "--plugins-dir", plugins.toString());
        long millis = (System.nanoTime() - start) / 1_000_000;

        assertEquals("LOW 25 http://example.com/login", result.stdout().trim());
        assertTrue(result.stderr().contains("Warning: plugin SlowTest took longer than 150 ms on "
                + "http://example.com/login and was skipped"), result.stderr());
        assertTrue(millis < 10_000, "took " + millis + " ms");
    }

    @Test
    void aBrokenJarIsReportedAndTheScanCarriesOn() throws IOException {
        PluginJars.broken(plugins.resolve("broken.jar"));
        PluginJars.plugin(plugins.resolve("keyword.jar"), KeywordTestPlugin.class);

        Captured result = run("--url", "http://example.com/login", "--quiet", "--plugins-dir", plugins.toString());

        assertEquals("LOW 25 http://example.com/login", result.stdout().trim());
        assertTrue(result.stderr().contains("Warning: could not load plugin broken.jar: not a readable JAR file"),
                result.stderr());
    }

    @Test
    void thePluginTimeoutMustBeInRange() {
        Captured tooLow = run("--url", "http://example.com/", "--plugin-timeout", "5");
        Captured tooHigh = run("--url", "http://example.com/", "--plugin-timeout", "60001");

        assertEquals(2, tooLow.exitCode());
        assertTrue(tooLow.stderr().contains("Invalid value for option '--plugin-timeout': 5 (must be 10-60000)"),
                tooLow.stderr());
        assertEquals(2, tooHigh.exitCode());
    }

    // --- --no-plugins -----------------------------------------------------------------------

    @Test
    void noPluginsSkipsLoadingEntirely() throws IOException {
        PluginJars.plugin(plugins.resolve("a-tracking.jar"), InstantiationTrackingPlugin.class);
        PluginJars.plugin(plugins.resolve("b-keyword.jar"), KeywordTestPlugin.class);
        PluginJars.broken(plugins.resolve("c-broken.jar"));

        Captured result = run("--url", "http://example.com/login", "--quiet", "--no-plugins",
                "--plugins-dir", plugins.toString());

        assertEquals("LOW 0 http://example.com/login", result.stdout().trim());
        // No plugin was instantiated, and the broken JAR was never even opened.
        assertNull(System.getProperty(InstantiationTrackingPlugin.PROPERTY));
        assertEquals("", result.stderr());
    }

    @Test
    void withoutNoPluginsTheSameDirectoryIsLoaded() throws IOException {
        // The control for noPluginsSkipsLoadingEntirely: the same setup does load.
        PluginJars.plugin(plugins.resolve("a-tracking.jar"), InstantiationTrackingPlugin.class);
        PluginJars.plugin(plugins.resolve("b-keyword.jar"), KeywordTestPlugin.class);
        PluginJars.broken(plugins.resolve("c-broken.jar"));

        Captured result = run("--url", "http://example.com/login", "--quiet", "--plugins-dir", plugins.toString());

        assertEquals("LOW 25 http://example.com/login", result.stdout().trim());
        assertEquals("true", System.getProperty(InstantiationTrackingPlugin.PROPERTY));
        assertTrue(result.stderr().contains("could not load plugin c-broken.jar"), result.stderr());
    }

    @Test
    void theDefaultDirectoryIsUsedWithoutPluginsDir() throws IOException {
        // The test JVM points phishnet.plugins.dir at an empty directory (see pom.xml).
        String saved = System.getProperty("phishnet.plugins.dir");
        PluginJars.plugin(plugins.resolve("keyword.jar"), KeywordTestPlugin.class);
        try {
            System.setProperty("phishnet.plugins.dir", plugins.toString());
            Captured result = run("--url", "http://example.com/login", "--quiet");
            assertEquals("LOW 25 http://example.com/login", result.stdout().trim());
        } finally {
            if (saved == null) {
                System.clearProperty("phishnet.plugins.dir");
            } else {
                System.setProperty("phishnet.plugins.dir", saved);
            }
        }
    }

    // --- phishnet plugins list ----------------------------------------------------------------

    @Test
    void pluginsListShowsEveryPluginAndItsStatus() throws IOException {
        PluginJars.plugin(plugins.resolve("a-keyword.jar"), KeywordTestPlugin.class);
        PluginJars.broken(plugins.resolve("b-broken.jar"));
        PluginJars.plugin(plugins.resolve("c-slow.jar"), SlowTestPlugin.class);

        Captured result = run("plugins", "list", "--plugins-dir", plugins.toString());

        assertEquals(0, result.exitCode(), result.stderr());
        List<String> lines = result.stdout().lines().toList();
        assertEquals("Plugins directory: " + plugins.toAbsolutePath().normalize(), lines.get(0));
        assertEquals("", lines.get(1));
        assertTrue(lines.get(2).matches("  NAME +VERSION +STATUS +DESCRIPTION"), lines.get(2));
        assertTrue(lines.get(3).matches("  KeywordTest +2\\.1\\.0 +loaded +Flags login URLs in tests \\(a-keyword\\.jar\\)"),
                lines.get(3));
        assertTrue(lines.get(4).matches("  b-broken\\.jar +- +failed +not a readable JAR file: .*"), lines.get(4));
        assertTrue(lines.get(5).matches("  SlowTest +1\\.0 +loaded +Never finishes in time \\(c-slow\\.jar\\)"),
                lines.get(5));
        assertEquals("", lines.get(6));
        assertEquals("2 loaded, 1 failed. Plugins are not sandboxed: install only plugins you trust.", lines.get(7));
        // Columns line up.
        assertEquals(lines.get(2).indexOf("STATUS"), lines.get(3).indexOf("loaded"));
        assertEquals(lines.get(2).indexOf("STATUS"), lines.get(4).indexOf("failed"));
    }

    @Test
    void pluginsListDoesNotRunPlugins() throws IOException {
        PluginJars.plugin(plugins.resolve("slow.jar"), SlowTestPlugin.class);

        long start = System.nanoTime();
        Captured result = run("plugins", "list", "--plugins-dir", plugins.toString());

        assertEquals(0, result.exitCode());
        assertTrue((System.nanoTime() - start) / 1_000_000 < 10_000);
    }

    @Test
    void pluginsListExplainsAnEmptyOrMissingDirectory() throws IOException {
        Files.createDirectories(plugins);
        Captured empty = run("plugins", "list", "--plugins-dir", plugins.toString());
        Captured missing = run("plugins", "list", "--plugins-dir", dir.resolve("nope").toString());

        assertEquals(0, empty.exitCode());
        assertEquals("No plugins installed in " + plugins.toAbsolutePath().normalize()
                + ". Copy a plugin JAR file there to install it.", empty.stdout().trim());
        assertEquals(0, missing.exitCode());
        assertTrue(missing.stdout().contains("doesn't exist"), missing.stdout());
    }

    @Test
    void pluginsWithoutASubcommandShowsItsUsage() {
        Captured result = run("plugins");

        assertEquals(2, result.exitCode());
        assertTrue(result.stderr().contains("Missing required command: list"), result.stderr());
        assertTrue(result.stderr().contains("phishnet plugins list --plugins-dir ./my-plugins"), result.stderr());
    }

    @Test
    void helpDescribesThePluginOptions() {
        Captured result = run("--help");

        assertTrue(result.stdout().contains("Plugin options:"), result.stdout());
        assertTrue(result.stdout().contains("--no-plugins"));
        assertTrue(result.stdout().contains("--plugins-dir=<path>"));
        assertTrue(result.stdout().contains("--plugin-timeout=<ms>"));
        assertTrue(result.stdout().contains("phishnet plugins list"));
    }
}
