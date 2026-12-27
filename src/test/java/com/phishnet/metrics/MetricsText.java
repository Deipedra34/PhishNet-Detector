package com.phishnet.metrics;

/** Reads values out of Prometheus text exposition output, for tests. */
public final class MetricsText {

    private MetricsText() {
    }

    /**
     * The value of {@code series} - a metric name with its labels as they're written,
     * e.g. {@code phishnet_scans_total{level="HIGH",type="url"}} - or 0 when the
     * output has no such series yet.
     */
    public static double value(String scrape, String series) {
        for (String line : scrape.split("\n")) {
            if (line.startsWith(series + " ")) {
                return Double.parseDouble(line.substring(series.length() + 1).trim().split(" ")[0]);
            }
        }
        return 0;
    }
}
