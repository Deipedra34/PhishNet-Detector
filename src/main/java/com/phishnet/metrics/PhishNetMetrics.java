package com.phishnet.metrics;

import com.phishnet.model.RiskLevel;
import io.prometheus.metrics.core.metrics.Counter;
import io.prometheus.metrics.expositionformats.PrometheusTextFormatWriter;
import io.prometheus.metrics.model.registry.PrometheusRegistry;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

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

    private static final PhishNetMetrics GLOBAL = new PhishNetMetrics(new PrometheusRegistry());

    private final PrometheusRegistry registry;
    private final PrometheusTextFormatWriter writer = PrometheusTextFormatWriter.create();
    private final Counter scans;

    /** Registers PhishNet's metrics in {@code registry}, which must not have them already. */
    public PhishNetMetrics(PrometheusRegistry registry) {
        this.registry = registry;
        this.scans = Counter.builder()
                .name("phishnet_scans_total")
                .help("Scans performed, by what was scanned and the risk level found")
                .labelNames("type", "level")
                .register(registry);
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
