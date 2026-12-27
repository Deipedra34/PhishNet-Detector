package com.phishnet.metrics;

import org.junit.jupiter.api.Test;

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
}
