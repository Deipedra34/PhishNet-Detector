package com.phishnet.metrics;

import com.phishnet.model.RiskLevel;
import org.junit.jupiter.api.Test;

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
}
