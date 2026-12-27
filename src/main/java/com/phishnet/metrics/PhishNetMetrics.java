package com.phishnet.metrics;

import com.phishnet.feeds.FeedSource;
import com.phishnet.model.RiskLevel;
import io.prometheus.metrics.core.metrics.Counter;
import io.prometheus.metrics.core.metrics.Histogram;
import io.prometheus.metrics.expositionformats.PrometheusTextFormatWriter;
import io.prometheus.metrics.model.registry.PrometheusRegistry;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * PhishNet's Prometheus metrics, and the registry they live in.
 *
 * <p>{@link #global()} is the instance the running process records into and that
 * {@code phishnet serve} exposes at {@code GET /metrics}. Tests can create their own
 * instance, with its own registry, to count from zero.
 *
 * <p>Safe to use from several threads at once.
 */
public final class PhishNetMetrics {

    /** What was scanned, as the {@code type} label has it. */
    public enum ScanType {
        URL("url"),
        EMAIL("email");

        private final String label;

        ScanType(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /**
     * Upper bounds of the scan duration buckets, in seconds. A URL scan with a live WHOIS
     * lookup can take up to the API's 20-second timeout, so they reach well past that.
     */
    static final double[] SCAN_DURATION_BUCKETS = {
            0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 30};

    private static final PhishNetMetrics GLOBAL = new PhishNetMetrics(new PrometheusRegistry());

    private final PrometheusRegistry registry;
    private final PrometheusTextFormatWriter writer = PrometheusTextFormatWriter.create();
    private final Counter scans;
    private final Histogram scanDuration;
    private final Counter apiRequests;
    private final Counter threatFeedMatches;
    private final Counter pluginEvaluations;
    private final Counter pluginFailures;
    private final Counter rateLimitRejections;

    /** Registers PhishNet's metrics in {@code registry}, which must not have them already. */
    public PhishNetMetrics(PrometheusRegistry registry) {
        this.registry = registry;
        this.scans = Counter.builder()
                .name("phishnet_scans_total")
                .help("Scans performed, by what was scanned and the risk level found")
                .labelNames("type", "level")
                .register(registry);
        this.scanDuration = Histogram.builder()
                .name("phishnet_scan_duration_seconds")
                .help("Time taken by one scan, from receiving the target to its score")
                .labelNames("type")
                .classicOnly()
                .classicUpperBounds(SCAN_DURATION_BUCKETS)
                .register(registry);
        this.apiRequests = Counter.builder()
                .name("phishnet_api_requests_total")
                .help("REST API requests answered, by endpoint and HTTP status code")
                .labelNames("endpoint", "status")
                .register(registry);
        this.threatFeedMatches = Counter.builder()
                .name("phishnet_threat_feed_matches_total")
                .help("Scans in which a threat feed listed the target, by feed")
                .labelNames("feed")
                .register(registry);
        this.pluginEvaluations = Counter.builder()
                .name("phishnet_plugin_evaluations_total")
                .help("Calls made to scoring plugins, by plugin name")
                .labelNames("plugin")
                .register(registry);
        this.pluginFailures = Counter.builder()
                .name("phishnet_plugin_failures_total")
                .help("Plugin calls that threw, returned nothing, or ran over the time limit, by plugin name")
                .labelNames("plugin")
                .register(registry);
        this.rateLimitRejections = Counter.builder()
                .name("phishnet_rate_limit_rejections_total")
                .help("Scan requests refused with 429 Too Many Requests by the rate limiter")
                .register(registry);

        // Every combination that can occur is exported from the start, at zero, so queries
        // and dashboards see a value (rather than no data) before the first scan or match.
        for (ScanType type : ScanType.values()) {
            for (RiskLevel level : RiskLevel.values()) {
                scans.initLabelValues(type.label(), level.name());
            }
            scanDuration.initLabelValues(type.label());
        }
        for (FeedSource feed : FeedSource.values()) {
            threatFeedMatches.initLabelValues(feed.id());
        }
    }

    /** A fresh instance with a registry of its own. */
    public static PhishNetMetrics create() {
        return new PhishNetMetrics(new PrometheusRegistry());
    }

    /** The process-wide instance. */
    public static PhishNetMetrics global() {
        return GLOBAL;
    }

    /** The registry the metrics are registered in. */
    public PrometheusRegistry registry() {
        return registry;
    }

    /** Counts one finished scan. */
    public void scanned(ScanType type, RiskLevel level) {
        scans.labelValues(type.label(), level.name()).inc();
    }

    /** Records how long one scan took. */
    public void scanDuration(ScanType type, Duration duration) {
        scanDuration.labelValues(type.label()).observe(duration.toNanos() / 1e9);
    }

    /**
     * Counts one answered API request.
     *
     * @param endpoint the endpoint's path; callers keep the set of values small (one per
     *                 endpoint, not one per URL requested), as every value is a new series
     */
    public void apiRequest(String endpoint, int status) {
        apiRequests.labelValues(endpoint, Integer.toString(status)).inc();
    }

    /** Counts one scan that {@code feed} listed the target of. */
    public void threatFeedMatch(FeedSource feed) {
        threatFeedMatches.labelValues(feed.id()).inc();
    }

    /** Counts one call to the plugin named {@code plugin}, whatever its outcome. */
    public void pluginEvaluation(String plugin) {
        pluginEvaluations.labelValues(plugin).inc();
    }

    /** Counts one call to the plugin named {@code plugin} that failed or timed out. */
    public void pluginFailure(String plugin) {
        pluginFailures.labelValues(plugin).inc();
    }

    /** Counts one request the rate limiter refused. */
    public void rateLimitRejection() {
        rateLimitRejections.inc();
    }

    /** Every metric's current value, in the Prometheus text exposition format. */
    public String scrape() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            writer.write(out, registry.scrape());
        } catch (IOException e) {
            // Only writes to memory, which doesn't fail.
            throw new UncheckedIOException(e);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    /** The {@code Content-Type} of {@link #scrape()}'s output. */
    public String contentType() {
        return writer.getContentType();
    }
}
