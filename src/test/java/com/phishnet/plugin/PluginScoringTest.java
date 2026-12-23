package com.phishnet.plugin;

import com.phishnet.analyzer.EmailAnalyzer;
import com.phishnet.analyzer.UrlAnalyzer;
import com.phishnet.model.DomainAgeResult;
import com.phishnet.model.EmailAnalysisResult;
import com.phishnet.model.PhishNetConfig;
import com.phishnet.model.RiskLevel;
import com.phishnet.model.RiskScore;
import com.phishnet.model.Signal;
import com.phishnet.model.SignalCategory;
import com.phishnet.model.UrlAnalysisResult;
import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;
import com.phishnet.scoring.RiskScorer;
import com.phishnet.util.ConfigLoader;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PluginScoringTest {

    private static final PhishNetConfig CONFIG = ConfigLoader.loadDefault();
    private static final RiskScorer SCORER = new RiskScorer(CONFIG);
    private static final UrlAnalyzer URLS = new UrlAnalyzer(CONFIG);

    private final PrintStream err = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);

    private PluginRunner runner(ScoringPlugin... plugins) {
        List<LoadedPlugin> loaded = new ArrayList<>();
        for (ScoringPlugin plugin : plugins) {
            loaded.add(LoadedPlugin.loaded(Path.of("test.jar"), plugin.metadata(), plugin));
        }
        return new PluginRunner(new PluginSet(null, loaded, List.of()), Duration.ofSeconds(5), err);
    }

    private static ScoringPlugin plugin(String name, Function<ScanContext, PluginResult> behavior) {
        return new ScoringPlugin() {
            @Override
            public PluginMetadata metadata() {
                return new PluginMetadata(name, "1.0", "");
            }

            @Override
            public PluginResult evaluate(ScanContext context) {
                return behavior.apply(context);
            }
        };
    }

    private static DomainAgeResult newDomain(String domain) {
        return DomainAgeResult.known(domain, LocalDate.now().minusDays(3), 3, "whois.example");
    }

    @Test
    void withoutPluginsTheScoreIsExactlyTheBuiltInOne() {
        String url = "http://paypa1-secure.tk/login?user=1";
        UrlAnalysisResult analysis = URLS.analyze(url);
        DomainAgeResult age = newDomain("paypa1-secure.tk");

        RiskScore expected = SCORER.score(analysis.signals(), age);
        try (PluginRunner none = runner()) {
            RiskScore actual = new PluginScoring(SCORER, none).scoreUrl(url, analysis, analysis.signals(), age);
            assertEquals(expected.score(), actual.score());
            assertEquals(expected.level(), actual.level());
            assertEquals(expected.signals(), actual.signals());
            assertEquals(expected.recommendation(), actual.recommendation());
        }
    }

    @Test
    void aPluginThatFlagsNothingLeavesTheScoreAlone() {
        String url = "https://example.com/";
        UrlAnalysisResult analysis = URLS.analyze(url);
        RiskScore expected = SCORER.score(analysis.signals(), DomainAgeResult.skipped());
        try (PluginRunner quiet = runner(plugin("Quiet", c -> PluginResult.none()))) {
            RiskScore actual = new PluginScoring(SCORER, quiet)
                    .scoreUrl(url, analysis, analysis.signals(), DomainAgeResult.skipped());
            assertEquals(expected.score(), actual.score());
            assertEquals(expected.signals(), actual.signals());
        }
    }

    @Test
    void aFlagAddsItsOwnPointsAsAPluginSignalListedLast() {
        String url = "http://paypa1-secure.tk/login";
        UrlAnalysisResult analysis = URLS.analyze(url);
        DomainAgeResult age = newDomain("paypa1-secure.tk");
        RiskScore builtIn = SCORER.score(analysis.signals(), age);

        try (PluginRunner plugins = runner(plugin("CustomRule", c -> PluginResult.flag(12, "Custom finding", "why")))) {
            RiskScore score = new PluginScoring(SCORER, plugins).scoreUrl(url, analysis, analysis.signals(), age);

            assertEquals(Math.min(100, builtIn.score() + 12), score.score());
            assertEquals(builtIn.signals().size() + 1, score.signals().size());
            assertEquals(builtIn.signals(), score.signals().subList(0, builtIn.signals().size()));
            Signal last = score.signals().get(score.signals().size() - 1);
            assertEquals("plugin:CustomRule", last.id());
            assertEquals(SignalCategory.PLUGIN, last.category());
            assertEquals("Custom finding", last.description());
            assertEquals("why", last.evidence());
            assertEquals(12, last.weight().getAsInt());
            assertTrue(PluginScoring.isPluginSignal(last));
            assertEquals("CustomRule", PluginScoring.pluginName(last));
        }
    }

    @Test
    void negativePointsLowerTheScoreButNeverBelowZero() {
        String url = "https://bit.ly/abc";
        UrlAnalysisResult analysis = URLS.analyze(url);
        int builtIn = SCORER.score(analysis.signals()).score();
        assertTrue(builtIn > 0, "the fixture URL should raise a built-in signal");

        try (PluginRunner small = runner(plugin("Allow", c -> PluginResult.flag(-1, "slightly trusted")));
             PluginRunner big = runner(plugin("Allow", c -> PluginResult.flag(-100, "fully trusted")))) {
            assertEquals(builtIn - 1, new PluginScoring(SCORER, small)
                    .scoreUrl(url, analysis, analysis.signals(), DomainAgeResult.skipped()).score());
            RiskScore floored = new PluginScoring(SCORER, big)
                    .scoreUrl(url, analysis, analysis.signals(), DomainAgeResult.skipped());
            assertEquals(0, floored.score());
            assertEquals(RiskLevel.LOW, floored.level());
        }
    }

    @Test
    void severalPluginsAllCountAndCanRaiseTheLevel() {
        String url = "https://example.com/";
        UrlAnalysisResult analysis = URLS.analyze(url);
        try (PluginRunner plugins = runner(
                plugin("RuleA", c -> PluginResult.flag(40, "a")),
                plugin("RuleB", c -> PluginResult.flag(40, "b")))) {
            RiskScore score = new PluginScoring(SCORER, plugins)
                    .scoreUrl(url, analysis, analysis.signals(), DomainAgeResult.skipped());
            assertEquals(80, score.score());
            assertEquals(RiskLevel.HIGH, score.level());
            assertEquals(List.of("plugin:RuleA", "plugin:RuleB"), score.signals().stream().map(Signal::id).toList());
        }
    }

    @Test
    void aUrlContextHoldsThePartsTheDomainAgeAndEverySignalSoFar() {
        String url = "http://paypa1-secure.tk/login/verify?user=1&next=%2Fhome#top";
        UrlAnalysisResult analysis = URLS.analyze(url);
        DomainAgeResult age = newDomain("paypa1-secure.tk");
        List<ScanContext> seen = new ArrayList<>();

        try (PluginRunner plugins = runner(plugin("Recorder", c -> {
            seen.add(c);
            return PluginResult.none();
        }))) {
            new PluginScoring(SCORER, plugins).scoreUrl(url, analysis, analysis.signals(), age);
        }
        ScanContext context = seen.get(0);
        assertEquals(ScanContext.TargetType.URL, context.type());
        assertEquals(url, context.target());
        assertEquals(url, context.url());
        assertEquals("paypa1-secure.tk", context.host());
        assertEquals("paypa1-secure.tk", context.registrableDomain());
        assertEquals("tk", context.tld());
        assertEquals("/login/verify", context.path());
        assertEquals("user=1&next=%2Fhome", context.query());
        assertEquals(OptionalLong.of(3), context.domainAgeDays());
        assertEquals("", context.subject());
        // The analyzer's signals, plus the domain age signal the scorer adds.
        assertTrue(context.hasSignal("suspiciousTld"), context.signals().toString());
        assertTrue(context.hasSignal(RiskScorer.DOMAIN_AGE_NEW), context.signals().toString());
        assertEquals(analysis.signals().size() + 1, context.signals().size());
        assertTrue(context.signals().stream().anyMatch(s -> s.category().equals("DOMAIN")));
    }

    @Test
    void anUnknownDomainAgeIsEmptyInTheContext() {
        String url = "https://example.com/";
        UrlAnalysisResult analysis = URLS.analyze(url);
        List<ScanContext> seen = new ArrayList<>();
        try (PluginRunner plugins = runner(plugin("Recorder", c -> {
            seen.add(c);
            return PluginResult.none();
        }))) {
            new PluginScoring(SCORER, plugins).scoreUrl(url, analysis, analysis.signals(), DomainAgeResult.skipped());
        }
        assertEquals(OptionalLong.empty(), seen.get(0).domainAgeDays());
        assertEquals("", seen.get(0).query());
    }

    @Test
    void anEmailContextHoldsTheHeadersAndLinks() throws Exception {
        String eml = """
                From: "PayPal Support" <support@paypa1-alerts.tk>
                Reply-To: collect@another.example
                To: victim@example.com
                Subject: Your account is on hold
                Content-Type: text/plain; charset=UTF-8

                Please sign in at http://paypa1-alerts.tk/login to keep your account.
                """;
        EmailAnalysisResult analysis = new EmailAnalyzer(CONFIG, URLS)
                .analyze(new ByteArrayInputStream(eml.getBytes(StandardCharsets.UTF_8)));
        List<ScanContext> seen = new ArrayList<>();

        try (PluginRunner plugins = runner(plugin("Recorder", c -> {
            seen.add(c);
            return PluginResult.flag(7, "email rule");
        }))) {
            RiskScore score = new PluginScoring(SCORER, plugins)
                    .scoreEmail("hold.eml", analysis, analysis.allSignals());
            assertEquals(Math.min(100, SCORER.score(analysis.allSignals()).score() + 7), score.score());
        }
        ScanContext context = seen.get(0);
        assertEquals(ScanContext.TargetType.EMAIL, context.type());
        assertEquals("hold.eml", context.target());
        assertEquals("support@paypa1-alerts.tk", context.sender());
        assertEquals("PayPal Support", context.senderDisplayName());
        assertEquals("collect@another.example", context.replyTo());
        assertEquals("Your account is on hold", context.subject());
        assertEquals(List.of("http://paypa1-alerts.tk/login"), context.links());
        assertEquals("", context.url());
        assertEquals(OptionalLong.empty(), context.domainAgeDays());
        assertFalse(context.signals().isEmpty());
    }

    @Test
    void theContextCannotBeUsedToChangeTheScan() {
        String url = "http://paypa1-secure.tk/login";
        UrlAnalysisResult analysis = URLS.analyze(url);
        List<Signal> signals = new ArrayList<>(analysis.signals());
        int before = signals.size();

        try (PluginRunner plugins = runner(plugin("Vandal", c -> {
            try {
                c.signals().clear();
            } catch (UnsupportedOperationException expected) {
                return PluginResult.flag(1, "read-only");
            }
            return PluginResult.flag(1, "writable");
        }))) {
            RiskScore score = new PluginScoring(SCORER, plugins)
                    .scoreUrl(url, analysis, signals, DomainAgeResult.skipped());
            assertEquals("read-only", score.signals().get(score.signals().size() - 1).description());
        }
        assertEquals(before, signals.size());
        assertEquals(before, analysis.signals().size());
    }

    @Test
    void theQueryIsTheTextBetweenTheQuestionMarkAndTheFragment() {
        assertEquals("", PluginScoring.queryOf("https://example.com/path"));
        assertEquals("a=1", PluginScoring.queryOf("https://example.com/?a=1"));
        assertEquals("a=1&b=2", PluginScoring.queryOf("https://example.com/p?a=1&b=2#frag"));
        assertEquals("", PluginScoring.queryOf("https://example.com/p?#frag"));
    }
}
