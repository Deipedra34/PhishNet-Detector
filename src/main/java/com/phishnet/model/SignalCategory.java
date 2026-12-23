package com.phishnet.model;

/**
 * Which analyzer produced a given {@link Signal}. Used for grouping and reporting.
 */
public enum SignalCategory {
    URL,
    SSL,
    EMAIL,
    DOMAIN,
    /** Raised by a scoring plugin (see {@code com.phishnet.plugin.api.ScoringPlugin}). */
    PLUGIN
}
