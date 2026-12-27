package com.phishnet.api;

import com.phishnet.metrics.PhishNetMetrics;
import com.phishnet.model.PhishNetConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

import static com.phishnet.metrics.MetricsText.value;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@code GET /metrics} over real HTTP, against an {@link ApiServer} on a free port. */
class MetricsEndpointTest {

    private static final String KEY = "test-api-key-0123456789abcdef";

    private final HttpClient http = HttpClient.newHttpClient();
    private final PhishNetMetrics metrics = PhishNetMetrics.create();
    private ApiServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop();
        }
    }

    /** A server with WHOIS and history off, recording into this test's own metrics. */
    private ApiServer newServer() {
        PrintStream log = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);
        return new ApiServer(new ScanService(PhishNetConfig.defaultConfig(), null, null, metrics), log)
                .withMetrics(metrics);
    }

    private HttpResponse<String> send(String method, String path, String apiKey, String json) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + server.port() + path))
                .method(method, json == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(json));
        if (json != null) {
            request.header("Content-Type", "application/json");
        }
        if (apiKey != null) {
            request.header(ApiServer.API_KEY_HEADER, apiKey);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> scrape(String apiKey) throws Exception {
        return send("GET", ApiServer.METRICS_PATH, apiKey, null);
    }

    @Test
    void metricsAreServedInThePrometheusTextFormat() throws Exception {
        server = newServer().start(0);

        HttpResponse<String> response = scrape(null);
        assertEquals(200, response.statusCode());
        String contentType = response.headers().firstValue("Content-Type").orElse("");
        assertTrue(contentType.startsWith("text/plain; version=0.0.4"), contentType);
        assertEquals("no-store", response.headers().firstValue("Cache-Control").orElse(null));
        assertTrue(response.body().contains("# TYPE phishnet_scans_total counter"), response.body());
        assertTrue(response.body().contains("# TYPE phishnet_scan_duration_seconds histogram"), response.body());
    }

    @Test
    void metricsNeedNoApiKeyByDefault() throws Exception {
        server = newServer().withApiKey(KEY).start(0);

        assertEquals(200, scrape(null).statusCode());
        assertEquals(200, scrape("wrong-key").statusCode());
        // The API itself still requires the key.
        assertEquals(401, send("GET", "/api/auth/check", null, null).statusCode());
    }

    @Test
    void urlScansIncrementTheScanCounterForTheirLevel() throws Exception {
        server = newServer().start(0);

        assertEquals(200, send("POST", "/api/scan/url", null, "{\"url\":\"http://paypa1-secure-login.tk/verify?redirect=http://evil.tk/x\"}").statusCode());
        assertEquals(200, send("POST", "/api/scan/url", null, "{\"url\":\"https://github.com/login\"}").statusCode());
        assertEquals(200, send("POST", "/api/scan/url", null, "{\"url\":\"https://github.com/\"}").statusCode());

        String body = scrape(null).body();
        assertEquals(1, value(body, "phishnet_scans_total{level=\"HIGH\",type=\"url\"}"));
        assertEquals(2, value(body, "phishnet_scans_total{level=\"LOW\",type=\"url\"}"));
        assertEquals(0, value(body, "phishnet_scans_total{level=\"LOW\",type=\"email\"}"));
    }

    @Test
    void emailScansIncrementTheScanCounter() throws Exception {
        server = newServer().start(0);
        String eml = "From: Alice <alice@example.com>\\r\\nTo: bob@example.com\\r\\nSubject: Lunch\\r\\n\\r\\nSee you at noon.\\r\\n";

        assertEquals(200, send("POST", "/api/scan/email", null, "{\"raw\":\"" + eml + "\"}").statusCode());

        String body = scrape(null).body();
        double emails = 0;
        for (String level : new String[] {"LOW", "MEDIUM", "HIGH"}) {
            emails += value(body, "phishnet_scans_total{level=\"" + level + "\",type=\"email\"}");
        }
        assertEquals(1, emails);
        assertEquals(1, value(body, "phishnet_scan_duration_seconds_count{type=\"email\"}"));
    }

    @Test
    void everyScanIsTimed() throws Exception {
        server = newServer().start(0);
        send("POST", "/api/scan/url", null, "{\"url\":\"https://github.com/\"}");
        send("POST", "/api/scan/url", null, "{\"url\":\"https://example.com/\"}");

        String body = scrape(null).body();
        assertEquals(2, value(body, "phishnet_scan_duration_seconds_count{type=\"url\"}"));
        assertEquals(2, value(body, "phishnet_scan_duration_seconds_bucket{type=\"url\",le=\"+Inf\"}"));
        assertTrue(value(body, "phishnet_scan_duration_seconds_sum{type=\"url\"}") > 0, body);
    }

    @Test
    void rejectedScansAreNotCounted() throws Exception {
        server = newServer().start(0);
        assertEquals(400, send("POST", "/api/scan/url", null, "{\"url\":\"\"}").statusCode());

        assertEquals(0, value(scrape(null).body(), "phishnet_scan_duration_seconds_count{type=\"url\"}"));
    }

    @Test
    void apiRequestsAreCountedByEndpointAndStatus() throws Exception {
        server = newServer().withApiKey(KEY).start(0);
        send("GET", "/api/health", null, null);
        send("GET", "/api/auth/check", KEY, null);
        send("GET", "/api/auth/check", null, null);
        send("GET", "/api/auth/check", "wrong-key", null);

        String body = scrape(null).body();
        assertEquals(1, value(body, "phishnet_api_requests_total{endpoint=\"/api/health\",status=\"200\"}"));
        assertEquals(1, value(body, "phishnet_api_requests_total{endpoint=\"/api/auth/check\",status=\"200\"}"));
        assertEquals(2, value(body, "phishnet_api_requests_total{endpoint=\"/api/auth/check\",status=\"401\"}"));
        // The scrape itself is counted once it has been answered.
        assertEquals(1, value(scrape(null).body(), "phishnet_api_requests_total{endpoint=\"/metrics\",status=\"200\"}"));
    }

    @Test
    void unknownApiPathsShareOneEndpointLabel() throws Exception {
        server = newServer().start(0);
        assertEquals(404, send("GET", "/api/does-not-exist", null, null).statusCode());
        assertEquals(404, send("GET", "/api/another/" + System.nanoTime(), null, null).statusCode());

        String body = scrape(null).body();
        assertEquals(2, value(body, "phishnet_api_requests_total{endpoint=\"other\",status=\"404\"}"));
        assertTrue(!body.contains("does-not-exist"), body);
    }

    @Test
    void rateLimitRejectionsAreCounted() throws Exception {
        server = newServer().withRateLimit(1).start(0);
        String scan = "{\"url\":\"https://github.com/\"}";
        assertEquals(200, send("POST", "/api/scan/url", null, scan).statusCode());
        assertEquals(429, send("POST", "/api/scan/url", null, scan).statusCode());
        assertEquals(429, send("POST", "/api/scan/url", null, scan).statusCode());

        String body = scrape(null).body();
        assertEquals(2, value(body, "phishnet_rate_limit_rejections_total"));
        assertEquals(2, value(body, "phishnet_api_requests_total{endpoint=\"/api/scan/url\",status=\"429\"}"));
        // Scraping is never rate limited.
        assertEquals(200, scrape(null).statusCode());
    }

    @Test
    void metricsRequireTheApiKeyWhenAskedTo() throws Exception {
        server = newServer().withApiKey(KEY).withMetricsAuth(true).start(0);

        assertEquals(401, scrape(null).statusCode());
        assertEquals(401, scrape("wrong-key").statusCode());
        HttpResponse<String> allowed = scrape(KEY);
        assertEquals(200, allowed.statusCode());
        assertTrue(allowed.body().contains("phishnet_scans_total"), allowed.body());
        // A refused scrape is still counted, so failing scrapers show up in the metrics.
        assertEquals(2, value(allowed.body(), "phishnet_api_requests_total{endpoint=\"/metrics\",status=\"401\"}"));
    }

    @Test
    void requiringTheKeyOnMetricsHasNoEffectWithoutAKey() throws Exception {
        server = newServer().withMetricsAuth(true).start(0);

        assertEquals(200, scrape(null).statusCode());
    }
}
