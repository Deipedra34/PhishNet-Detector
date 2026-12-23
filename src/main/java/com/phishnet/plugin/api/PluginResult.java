package com.phishnet.plugin.api;

import java.util.Objects;

/**
 * What a plugin concluded about one scan: either nothing ({@link #none()}), or a signal
 * with a score contribution and a human-readable reason ({@link #flag}).
 *
 * <p>The contribution is added to the scan's 0-100 risk score like the weight of any
 * built-in signal: a typical built-in signal adds 10 to 30 points, a match in a threat
 * intelligence feed 70. It may be negative, for a rule that vouches for a target, and is
 * limited to -100..100; the total score stays within 0..100.
 */
public final class PluginResult {

    /** The largest contribution, either way, that a single result can make. */
    public static final int MAX_SCORE = 100;

    private static final PluginResult NONE = new PluginResult(false, 0, "", "");

    private final boolean flagged;
    private final int score;
    private final String label;
    private final String detail;

    private PluginResult(boolean flagged, int score, String label, String detail) {
        this.flagged = flagged;
        this.score = score;
        this.label = label;
        this.detail = detail;
    }

    /** Nothing to add for this scan. */
    public static PluginResult none() {
        return NONE;
    }

    /**
     * A signal for this scan.
     *
     * @param score contribution to the risk score, -100..100 (larger values are capped)
     * @param label why, in one short sentence, e.g. "URL contains a watched keyword"
     * @throws IllegalArgumentException if {@code label} is blank
     */
    public static PluginResult flag(int score, String label) {
        return flag(score, label, "");
    }

    /**
     * A signal for this scan, with a detail shown next to the reason in verbose output,
     * e.g. the keyword that matched.
     *
     * @param score  contribution to the risk score, -100..100 (larger values are capped)
     * @param label  why, in one short sentence
     * @param detail what exactly matched; may be empty
     * @throws IllegalArgumentException if {@code label} is blank
     */
    public static PluginResult flag(int score, String label, String detail) {
        Objects.requireNonNull(label, "label");
        if (label.isBlank()) {
            throw new IllegalArgumentException("label must not be blank");
        }
        int capped = Math.max(-MAX_SCORE, Math.min(MAX_SCORE, score));
        return new PluginResult(true, capped, label.strip(), detail == null ? "" : detail.strip());
    }

    /** Whether this result adds a signal; false for {@link #none()}. */
    public boolean flagged() {
        return flagged;
    }

    /** The score contribution, -100..100; 0 for {@link #none()}. */
    public int score() {
        return score;
    }

    /** The reason; empty for {@link #none()}. */
    public String label() {
        return label;
    }

    /** The detail; possibly empty. */
    public String detail() {
        return detail;
    }

    @Override
    public String toString() {
        return flagged ? "PluginResult[" + score + ", " + label + (detail.isEmpty() ? "" : ", " + detail) + "]"
                : "PluginResult[none]";
    }
}
