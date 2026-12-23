package com.phishnet.scoring;

import com.phishnet.i18n.Messages;
import com.phishnet.i18n.Text;
import com.phishnet.model.DomainAgeResult;
import com.phishnet.model.PhishNetConfig;
import com.phishnet.model.RiskLevel;
import com.phishnet.model.RiskScore;
import com.phishnet.model.Signal;
import com.phishnet.model.SignalCategory;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Turns whatever signals the analyzers raised into a single 0-100 score and
 * a RiskLevel label. Weights and thresholds only live here - analyzers just
 * report what they found, they don't assign points.
 *
 * No parsing, no certificate checks, no email handling in this class on
 * purpose, so it can be tested with hand-built signal lists.
 */
public final class RiskScorer {

    public static final String DOMAIN_AGE_NEW = "domainAgeNew";
    public static final String DOMAIN_AGE_RECENT = "domainAgeRecent";
    public static final String DOMAIN_AGE_ESTABLISHED = "domainAgeEstablished";

    /** The scanned URL itself is listed in a threat intelligence feed (OpenPhish, PhishTank). */
    public static final String KNOWN_PHISHING_URL = "knownPhishingUrl";

    /** Other URLs on the scanned URL's host are listed in a threat intelligence feed. */
    public static final String KNOWN_PHISHING_DOMAIN = "knownPhishingDomain";

    /**
     * Weights used when a config doesn't mention a signal at all, for signals
     * whose generic fallback (10) would badly misrepresent them. A threat feed
     * listing is near-certain evidence, so a custom config written before the
     * feeds existed still has to score it close to what the bundled config does.
     */
    private static final Map<String, Integer> FALLBACK_WEIGHTS = Map.of(
            KNOWN_PHISHING_URL, 70,
            KNOWN_PHISHING_DOMAIN, 40);

    private final PhishNetConfig config;

    public RiskScorer(PhishNetConfig config) {
        this.config = config;
    }

    /**
     * Scores a combined list of signals from one or more analyzers. Weight
     * lookup is by signal id; if the same id shows up twice (e.g. two risky
     * links in one email) it counts twice. Clamps to 0-100, then maps to a
     * RiskLevel via the configured thresholds.
     */
    public RiskScore score(List<Signal> signals) {
        return score(signals, 0);
    }

    /**
     * Like {@link #score(List)}, plus a WHOIS domain age. Relative to the
     * configured day thresholds (boundaries: {@code age < domainAgeNewDays} is new,
     * {@code age <= domainAgeRecentDays} is recent):
     * <ul>
     *   <li>new: adds a {@code domainAgeNew} signal</li>
     *   <li>recent: adds a {@code domainAgeRecent} signal</li>
     *   <li>older: applies the {@code domainAgeEstablished} weight (normally a small
     *       negative number) without adding a signal - being old isn't a red flag,
     *       so it shouldn't be listed as one</li>
     * </ul>
     * An UNKNOWN or SKIPPED age contributes nothing at all.
     */
    public RiskScore score(List<Signal> signals, DomainAgeResult domainAge) {
        return score(signals, domainAge, List.of());
    }

    /**
     * Like {@link #score(List, DomainAgeResult)}, with {@code extra} signals (the scoring
     * plugins') listed and counted after everything else, the domain age signal included.
     */
    public RiskScore score(List<Signal> signals, DomainAgeResult domainAge, List<Signal> extra) {
        List<Signal> combined = new ArrayList<>(signals);
        int adjustment = 0;
        if (domainAge != null && domainAge.isKnown()) {
            var scoring = config.scoring();
            long age = domainAge.ageDays();
            String evidence = domainAge.domain() + " created " + domainAge.creationDate();
            if (age < scoring.domainAgeNewDays()) {
                combined.add(new Signal(DOMAIN_AGE_NEW, SignalCategory.DOMAIN,
                        Text.of("signal.domainAgeNew", domainAge.age()), evidence));
            } else if (age <= scoring.domainAgeRecentDays()) {
                combined.add(new Signal(DOMAIN_AGE_RECENT, SignalCategory.DOMAIN,
                        Text.of("signal.domainAgeRecent", domainAge.age()), evidence));
            } else {
                // Fallback 0, not the usual 10: a config written before this signal existed
                // must not start penalizing every well-established domain.
                adjustment = scoring.weightOf(DOMAIN_AGE_ESTABLISHED, 0);
            }
        }
        combined.addAll(extra);
        return score(combined, adjustment);
    }

    private RiskScore score(List<Signal> signals, int adjustment) {
        var scoring = config.scoring();

        int total = adjustment;
        for (Signal signal : signals) {
            // A signal with its own weight (a plugin's) adds exactly that; the rest are looked up.
            total += signal.weight().isPresent()
                    ? signal.weight().getAsInt()
                    : scoring.weightOf(signal.id(), FALLBACK_WEIGHTS.getOrDefault(signal.id(), 10));
        }
        int clamped = Math.max(0, Math.min(100, total));

        RiskLevel level;
        if (clamped >= scoring.highThreshold()) {
            level = RiskLevel.HIGH;
        } else if (clamped >= scoring.mediumThreshold()) {
            level = RiskLevel.MEDIUM;
        } else {
            level = RiskLevel.LOW;
        }

        return new RiskScore(clamped, level, signals, recommendationFor(level));
    }

    private static String recommendationFor(RiskLevel level) {
        // Stored in English; RiskScore.recommendation(Messages) shows it in other languages.
        return Messages.english().get("recommendation." + level.name());
    }
}
