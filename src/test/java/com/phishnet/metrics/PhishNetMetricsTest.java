package com.phishnet.metrics;

import com.phishnet.feeds.FeedSource;
import com.phishnet.model.RiskLevel;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static com.phishnet.metrics.MetricsText.value;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PhishNetMetricsTest {

    @Test
    void scrapeUsesThePrometheusTextFormat() {
        PhishNetMetrics metrics = PhishNetMetrics.create();
        assertTrue(metrics.contentType().startsWith("text/plain; version=0.0.4"), metrics.contentType());
    }

    @Test
    void eachInstanceHasItsOwnRegistry() {
        assertNotSame(PhishNetMetrics.create().registry(), PhishNetMetrics.create().registry());
        assertSame(PhishNetMetrics.global(), PhishNetMetrics.global());
    }

    @Test
    void scansAreCountedByTypeAndLevel() {
        PhishNetMetrics metrics = PhishNetMetrics.create();
        metrics.scanned(PhishNetMetrics.ScanType.URL, RiskLevel.HIGH);
        metrics.scanned(PhishNetMetrics.ScanType.URL, RiskLevel.HIGH);
        metrics.scanned(PhishNetMetrics.ScanType.EMAIL, RiskLevel.LOW);

        String scrape = metrics.scrape();
        assertTrue(scrape.contains("# TYPE phishnet_scans_total counter"), scrape);
        assertEquals(2, value(scrape, "phishnet_scans_total{level=\"HIGH\",type=\"url\"}"));
        assertEquals(1, value(scrape, "phishnet_scans_total{level=\"LOW\",type=\"email\"}"));
        assertEquals(0, value(scrape, "phishnet_scans_total{level=\"MEDIUM\",type=\"url\"}"));
    }

    @Test
    void scanDurationsFillTheHistogramBuckets() {
        PhishNetMetrics metrics = PhishNetMetrics.create();
        metrics.scanDuration(PhishNetMetrics.ScanType.URL, Duration.ofMillis(30));
        metrics.scanDuration(PhishNetMetrics.ScanType.URL, Duration.ofSeconds(3));

        String scrape = metrics.scrape();
        assertTrue(scrape.contains("# TYPE phishnet_scan_duration_seconds histogram"), scrape);
        assertEquals(0, value(scrape, "phishnet_scan_duration_seconds_bucket{type=\"url\",le=\"0.025\"}"));
        assertEquals(1, value(scrape, "phishnet_scan_duration_seconds_bucket{type=\"url\",le=\"0.05\"}"));
        assertEquals(2, value(scrape, "phishnet_scan_duration_seconds_bucket{type=\"url\",le=\"5.0\"}"));
        assertEquals(2, value(scrape, "phishnet_scan_duration_seconds_bucket{type=\"url\",le=\"+Inf\"}"));
        assertEquals(2, value(scrape, "phishnet_scan_duration_seconds_count{type=\"url\"}"));
        assertEquals(3.03, value(scrape, "phishnet_scan_duration_seconds_sum{type=\"url\"}"), 1e-9);
    }

    @Test
    void durationBucketsReachPastTheApiScanTimeout() {
        double[] buckets = PhishNetMetrics.SCAN_DURATION_BUCKETS;
        assertTrue(buckets[buckets.length - 1] > 20, "largest bucket " + buckets[buckets.length - 1]);
    }

    @Test
    void apiRequestsAreCountedByEndpointAndStatus() {
        PhishNetMetrics metrics = PhishNetMetrics.create();
        metrics.apiRequest("/api/scan/url", 200);
        metrics.apiRequest("/api/scan/url", 200);
        metrics.apiRequest("/api/scan/url", 401);

        String scrape = metrics.scrape();
        assertEquals(2, value(scrape, "phishnet_api_requests_total{endpoint=\"/api/scan/url\",status=\"200\"}"));
        assertEquals(1, value(scrape, "phishnet_api_requests_total{endpoint=\"/api/scan/url\",status=\"401\"}"));
    }

    @Test
    void threatFeedMatchesAreCountedByFeed() {
        PhishNetMetrics metrics = PhishNetMetrics.create();
        metrics.threatFeedMatch(FeedSource.OPENPHISH);
        metrics.threatFeedMatch(FeedSource.OPENPHISH);
        metrics.threatFeedMatch(FeedSource.PHISHTANK);

        String scrape = metrics.scrape();
        assertEquals(2, value(scrape, "phishnet_threat_feed_matches_total{feed=\"openphish\"}"));
        assertEquals(1, value(scrape, "phishnet_threat_feed_matches_total{feed=\"phishtank\"}"));
    }

    @Test
    void pluginEvaluationsAndFailuresAreCountedByPlugin() {
        PhishNetMetrics metrics = PhishNetMetrics.create();
        metrics.pluginEvaluation("brand-check");
        metrics.pluginEvaluation("brand-check");
        metrics.pluginFailure("brand-check");

        String scrape = metrics.scrape();
        assertEquals(2, value(scrape, "phishnet_plugin_evaluations_total{plugin=\"brand-check\"}"));
        assertEquals(1, value(scrape, "phishnet_plugin_failures_total{plugin=\"brand-check\"}"));
    }

    @Test
    void rateLimitRejectionsAreCountedAndStartAtZero() {
        PhishNetMetrics metrics = PhishNetMetrics.create();
        assertTrue(metrics.scrape().contains("phishnet_rate_limit_rejections_total 0.0"), metrics.scrape());

        metrics.rateLimitRejection();
        metrics.rateLimitRejection();
        assertEquals(2, value(metrics.scrape(), "phishnet_rate_limit_rejections_total"));
    }

    @Test
    void everyKnownScanAndFeedSeriesStartsAtZero() {
        String scrape = PhishNetMetrics.create().scrape();
        for (String type : new String[] {"url", "email"}) {
            for (RiskLevel level : RiskLevel.values()) {
                String series = "phishnet_scans_total{level=\"" + level + "\",type=\"" + type + "\"} 0.0";
                assertTrue(scrape.contains(series), series);
            }
            assertTrue(scrape.contains("phishnet_scan_duration_seconds_count{type=\"" + type + "\"} 0"), type);
        }
        for (FeedSource feed : FeedSource.values()) {
            String series = "phishnet_threat_feed_matches_total{feed=\"" + feed.id() + "\"} 0.0";
            assertTrue(scrape.contains(series), series);
        }
    }
}
