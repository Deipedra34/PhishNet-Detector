package com.phishnet.plugin;

import com.phishnet.model.DomainAgeResult;
import com.phishnet.model.EmailAnalysisResult;
import com.phishnet.model.RiskScore;
import com.phishnet.model.Signal;
import com.phishnet.model.SignalCategory;
import com.phishnet.model.UrlAnalysisResult;
import com.phishnet.model.UrlComponents;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.scoring.RiskScorer;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.OptionalLong;

/**
 * Scores a scan with the scoring plugins' signals counted in.
 *
 * <p>The built-in signals are scored first, exactly as without plugins. The plugins then
 * see that result (the target, the domain age, and every signal so far, the domain age
 * signal included), and each signal they raise is added after the built-in ones, with
 * the plugin's own score as its weight. With no plugins, or when none of them flags the
 * scan, the score is exactly the built-in one.
 *
 * <p>Safe to use from several threads at once.
 */
public final class PluginScoring {

    /** Prefix of a plugin signal's id; the rest is the plugin's name. */
    public static final String SIGNAL_PREFIX = "plugin:";

    private final RiskScorer scorer;
    private final PluginRunner plugins;

    public PluginScoring(RiskScorer scorer, PluginRunner plugins) {
        this.scorer = Objects.requireNonNull(scorer);
        this.plugins = Objects.requireNonNull(plugins);
    }

    /**
     * Scores a URL scan.
     *
     * @param signals the analyzer's and threat feeds' signals
     */
    public RiskScore scoreUrl(String url, UrlAnalysisResult analysis, List<Signal> signals,
                              DomainAgeResult domainAge) {
        RiskScore builtIn = scorer.score(signals, domainAge);
        if (plugins.isEmpty()) {
            return builtIn;
        }
        UrlComponents parts = analysis.components();
        ScanContext context = ScanContext.builder(ScanContext.TargetType.URL, url)
                .url(url, parts.host(), parts.registrableDomain(), parts.tld(), parts.path(), queryOf(url))
                .domainAgeDays(domainAge != null && domainAge.isKnown()
                        ? OptionalLong.of(domainAge.ageDays())
                        : OptionalLong.empty())
                .signals(forPlugins(builtIn.signals()))
                .build();
        List<Signal> extra = run(context);
        return extra.isEmpty() ? builtIn : scorer.score(signals, domainAge, extra);
    }

    /**
     * Scores an email scan.
     *
     * @param target  how the email is named in reports (its file name)
     * @param signals the analyzer's and threat feeds' signals
     */
    public RiskScore scoreEmail(String target, EmailAnalysisResult analysis, List<Signal> signals) {
        RiskScore builtIn = scorer.score(signals);
        if (plugins.isEmpty()) {
            return builtIn;
        }
        List<String> links = analysis.linkResults().stream().map(link -> link.components().rawUrl()).toList();
        ScanContext context = ScanContext.builder(ScanContext.TargetType.EMAIL, target)
                .email(analysis.senderAddress(), analysis.displayName(), analysis.replyToAddress(),
                        analysis.subject(), links)
                .signals(forPlugins(builtIn.signals()))
                .build();
        List<Signal> extra = run(context);
        return extra.isEmpty() ? builtIn : scorer.score(signals, null, extra);
    }

    /** Whether {@code signal} was raised by a plugin. */
    public static boolean isPluginSignal(Signal signal) {
        return signal.category() == SignalCategory.PLUGIN && signal.id().startsWith(SIGNAL_PREFIX);
    }

    /** The name of the plugin that raised {@code signal} (see {@link #isPluginSignal}). */
    public static String pluginName(Signal signal) {
        return signal.id().substring(SIGNAL_PREFIX.length());
    }

    private List<Signal> run(ScanContext context) {
        List<Signal> extra = new ArrayList<>();
        for (PluginRunner.Finding finding : plugins.evaluate(context)) {
            PluginResult result = finding.result();
            extra.add(Signal.weighted(SIGNAL_PREFIX + finding.plugin().name(), SignalCategory.PLUGIN,
                    result.label(), result.detail(), result.score()));
        }
        return extra;
    }

    private static List<ScanContext.Signal> forPlugins(List<Signal> signals) {
        return signals.stream()
                .map(s -> new ScanContext.Signal(s.id(), s.category().name(), s.description(), s.evidence()))
                .toList();
    }

    /** The query string of {@code url}, without the {@code ?} or any fragment; empty if it has none. */
    static String queryOf(String url) {
        int start = url.indexOf('?');
        if (start < 0) {
            return "";
        }
        int end = url.indexOf('#', start);
        return end < 0 ? url.substring(start + 1) : url.substring(start + 1, end);
    }
}
