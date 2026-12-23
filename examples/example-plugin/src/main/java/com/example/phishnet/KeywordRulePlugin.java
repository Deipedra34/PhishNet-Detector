package com.example.phishnet;

import com.phishnet.plugin.api.PluginMetadata;
import com.phishnet.plugin.api.PluginResult;
import com.phishnet.plugin.api.ScanContext;
import com.phishnet.plugin.api.ScoringPlugin;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * An example PhishNet scoring plugin: flags targets that contain words from a watch list.
 *
 * <p>For a URL scan it looks at the host, path, and query string; for an email scan, at the
 * subject line and every link in the message. Each watched word found adds
 * {@value #POINTS_PER_KEYWORD} points, up to {@value #MAX_POINTS} in total.
 *
 * <p>The watch list is {@link #DEFAULT_KEYWORDS}, or the comma-separated words in the
 * {@code PHISHNET_KEYWORDS} environment variable when it's set, for example
 * {@code PHISHNET_KEYWORDS=invoice,payroll,acme-sso}.
 *
 * <p>What makes it a plugin:
 * <ul>
 *   <li>it implements {@link ScoringPlugin} and has a public no-argument constructor;</li>
 *   <li>its class name is listed in
 *       {@code META-INF/services/com.phishnet.plugin.api.ScoringPlugin} inside the JAR;</li>
 *   <li>it uses nothing but the JDK and the {@code com.phishnet.plugin.api} package.</li>
 * </ul>
 */
public final class KeywordRulePlugin implements ScoringPlugin {

    /** Watched words when {@code PHISHNET_KEYWORDS} isn't set. Lower case. */
    static final List<String> DEFAULT_KEYWORDS = List.of(
            "verify", "suspended", "unlock", "wallet", "invoice", "password-reset", "account-update");

    static final int POINTS_PER_KEYWORD = 10;
    static final int MAX_POINTS = 30;

    // PhishNet's --batch mode calls evaluate() from several threads at once. This plugin
    // is safe for that because its only state is this list, which never changes after
    // the constructor has run.
    private final List<String> keywords;

    /** Called once by PhishNet when it loads the plugin, before the first scan. Keep it quick. */
    public KeywordRulePlugin() {
        this(System.getenv("PHISHNET_KEYWORDS"));
    }

    /** For tests: {@code commaSeparated} as the watch list, or the defaults when it's null or blank. */
    KeywordRulePlugin(String commaSeparated) {
        if (commaSeparated == null || commaSeparated.isBlank()) {
            this.keywords = DEFAULT_KEYWORDS;
        } else {
            this.keywords = Arrays.stream(commaSeparated.split(","))
                    .map(word -> word.strip().toLowerCase(Locale.ROOT))
                    .filter(word -> !word.isEmpty())
                    .distinct()
                    .toList();
        }
    }

    /**
     * Shown by {@code phishnet plugins list}. The name also labels this plugin's findings
     * in scan reports ("[Plugin: KeywordRule] ..."), so it can't contain spaces.
     */
    @Override
    public PluginMetadata metadata() {
        return new PluginMetadata("KeywordRule", "1.0.0",
                "Flags URLs and emails that contain watched keywords (" + keywords.size() + " words)");
    }

    /**
     * Called once per scanned URL or email. PhishNet gives each call a time limit (1 second
     * by default), so it must not do slow work such as network requests without a short
     * timeout of its own. If it throws, PhishNet prints a warning and ignores the plugin for
     * that scan; the scan itself carries on.
     */
    @Override
    public PluginResult evaluate(ScanContext context) {
        // Everything in the context is read-only: a plugin can look, but it can't change
        // the scan or the signals PhishNet's own analyzers raised.
        String text = context.type() == ScanContext.TargetType.URL
                ? context.host() + " " + context.path() + " " + context.query()
                : context.subject() + " " + String.join(" ", context.links());
        text = text.toLowerCase(Locale.ROOT);

        List<String> found = new ArrayList<>();
        for (String keyword : keywords) {
            if (text.contains(keyword)) {
                found.add(keyword);
            }
        }
        if (found.isEmpty()) {
            // Nothing to report: the plugin adds no signal and no points.
            return PluginResult.none();
        }

        int points = Math.min(MAX_POINTS, found.size() * POINTS_PER_KEYWORD);
        String label = found.size() == 1
                ? "Contains the watched keyword \"" + found.get(0) + "\""
                : "Contains " + found.size() + " watched keywords";
        // The label is shown in every report; the detail only in --verbose output.
        return PluginResult.flag(points, label, "matched: " + String.join(", ", found));
    }
}
