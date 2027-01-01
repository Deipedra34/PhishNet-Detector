package com.phishnet.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishnet.auth.AccountService;
import com.phishnet.auth.PasswordHasher;
import com.phishnet.auth.Role;
import com.phishnet.auth.UserStore;
import com.phishnet.history.HistoryDatabase;
import com.phishnet.metrics.PhishNetMetrics;
import com.phishnet.model.PhishNetConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Logging in and managing users over real HTTP, next to the API key. */
class AccountsApiTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String KEY = "test-api-key-0123456789abcdef";
    private static final String PASSWORD = "correct horse battery";
    private static final String SCAN = "{\"url\":\"https://github.com/\"}";

    @TempDir
    Path tempDir;

    private final HttpClient http = HttpClient.newHttpClient();
    private final ByteArrayOutputStream log = new ByteArrayOutputStream();
    private final PhishNetMetrics metrics = PhishNetMetrics.create();
    private Instant now = Instant.parse("2027-01-01T10:00:00Z");
    private AccountService accounts;
    private ApiServer server;

    /** Reads {@link #now}, so a test can move time along. */
    private final Clock clock = new Clock() {
        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    };

    private record Response(int status, String body, List<String> setCookies, String retryAfter) {
        JsonNode json() throws IOException {
            return MAPPER.readTree(body);
        }

        /** What a browser would send back: "name=value; name=value". */
        String cookies() {
            return String.join("; ", setCookies.stream().map(cookie -> cookie.split(";")[0]).toList());
        }
    }

    @BeforeEach
    void start() throws Exception {
        HistoryDatabase database = new HistoryDatabase(tempDir.resolve("history.db"), false, System.err);
        accounts = new AccountService(new UserStore(database, clock), () -> new byte[32], new PasswordHasher(4), clock);
        accounts.createUser("admin", PASSWORD, Role.ADMIN);
        accounts.createUser("bob", PASSWORD, Role.USER);
        server = newServer()
                .withHistory(database)
                .withAccounts(accounts)
                .start(0);
    }

    private ApiServer newServer() {
        PrintStream out = new PrintStream(log, true, StandardCharsets.UTF_8);
        return new ApiServer(new ScanService(PhishNetConfig.defaultConfig(), null, null, metrics), out)
                .withMetrics(metrics).withApiKey(KEY);
    }

    @AfterEach
    void stop() {
        server.stop();
    }

    private Response send(String method, String path, String cookies, String json, String... headers)
            throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + server.port() + path))
                .method(method, json == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(json));
        if (cookies != null) {
            request.header("Cookie", cookies);
        }
        for (int i = 0; i < headers.length; i += 2) {
            request.header(headers[i], headers[i + 1]);
        }
        HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        return new Response(response.statusCode(), response.body(), response.headers().allValues("Set-Cookie"),
                response.headers().firstValue("Retry-After").orElse(null));
    }

    private Response login(String username, String password, String... headers) throws Exception {
        return send("POST", "/api/auth/login", null,
                "{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}", headers);
    }

    private String session(String username) throws Exception {
        Response response = login(username, PASSWORD);
        assertEquals(200, response.status(), response.body());
        return response.cookies();
    }

    // --- logging in and out ---------------------------------------------------------

    @Test
    void loginSetsHttpOnlySameSiteCookiesAndNoTokenInTheBody() throws Exception {
        Response response = login("bob", PASSWORD);

        assertEquals(200, response.status());
        assertEquals("bob", response.json().get("username").asText());
        assertEquals("user", response.json().get("role").asText());
        assertEquals(2, response.setCookies().size());
        for (String cookie : response.setCookies()) {
            assertTrue(cookie.contains("; HttpOnly"), cookie);
            assertTrue(cookie.contains("; SameSite=Strict"), cookie);
            assertFalse(cookie.contains("Secure"), "plain HTTP");
            assertFalse(response.body().contains(cookie.split("[=;]")[1]), "tokens travel in cookies only");
        }
        assertFalse(response.body().toLowerCase().contains("password"), response.body());
        assertTrue(login("bob", PASSWORD, "X-Forwarded-Proto", "https").setCookies().get(0).contains("; Secure"));
    }

    @Test
    void refusedLoginsAllLookTheSame() throws Exception {
        long bob = accounts.store().findCredentials("bob").orElseThrow().user().id();
        accounts.updateUser(bob, null, true, null);

        Response wrong = login("admin", "wrong password");
        assertEquals(401, wrong.status());
        assertEquals("Wrong username or password", wrong.json().get("error").asText());
        assertEquals(List.of(), wrong.setCookies());
        assertEquals(wrong.body(), login("nobody", PASSWORD).body());
        assertEquals(wrong.body(), login("bob", PASSWORD).body());
        assertEquals(400, send("POST", "/api/auth/login", null, "{\"username\":\"bob\"}").status());
    }

    @Test
    void meTellsWhoIsLoggedIn() throws Exception {
        assertEquals("bob", send("GET", "/api/auth/me", session("bob"), null).json().get("username").asText());
        assertEquals(401, send("GET", "/api/auth/me", null, null).status());
        assertEquals(401, send("GET", "/api/auth/me", null, null, "X-API-Key", KEY).status(), "a key is nobody");
    }

    @Test
    void refreshKeepsASessionGoingAfterTheAccessTokenExpires() throws Exception {
        String cookies = session("bob");
        now = now.plusSeconds(16 * 60);
        assertEquals(401, send("GET", "/api/history", cookies, null).status());

        Response refreshed = send("POST", "/api/auth/refresh", cookies, null);
        assertEquals(200, refreshed.status(), refreshed.body());
        assertEquals(200, send("GET", "/api/history", refreshed.cookies(), null).status());
        assertEquals(401, send("POST", "/api/auth/refresh", null, null).status());
    }

    @Test
    void logoutEndsTheSessionAndClearsTheCookies() throws Exception {
        String cookies = session("bob");

        Response response = send("POST", "/api/auth/logout", cookies, null);

        assertEquals(200, response.status());
        assertTrue(response.setCookies().stream().allMatch(cookie -> cookie.contains("Max-Age=0")));
        assertEquals(401, send("GET", "/api/history", cookies, null).status(), "a kept copy is useless");
        assertEquals(401, send("POST", "/api/auth/refresh", cookies, null).status());
        assertEquals(200, send("POST", "/api/auth/logout", null, null).status());
    }

    @Test
    void statusSaysWhetherAccountsExist() throws Exception {
        assertTrue(send("GET", "/api/auth/status", null, null).json().get("accountsEnabled").asBoolean());

        server.stop();
        server = newServer().withAccounts(AccountService.of(
                new HistoryDatabase(tempDir.resolve("empty.db"), false, System.err))).start(0);
        assertFalse(send("GET", "/api/auth/status", null, null).json().get("accountsEnabled").asBoolean());
    }

    // --- sessions on the other endpoints --------------------------------------------

    @Test
    void aSessionOrTheKeyOpensTheExistingEndpoints() throws Exception {
        String cookies = session("bob");
        for (String path : List.of("/api/history", "/api/history/stats", "/api/auth/check")) {
            assertEquals(200, send("GET", path, cookies, null).status(), path);
            assertEquals(200, send("GET", path, null, null, "X-API-Key", KEY).status(), path);
            assertEquals(401, send("GET", path, null, null).status(), path);
            assertEquals(401, send("GET", path, "phishnet_session=forged", null).status(), path);
        }
        assertEquals(200, send("POST", "/api/scan/url", cookies, SCAN).status());
        assertEquals(200, send("POST", "/api/scan/url", null, SCAN, "X-API-Key", KEY).status());
        assertEquals(ApiServer.UNAUTHORIZED_MESSAGE,
                send("GET", "/api/history", null, null).json().get("error").asText());
    }

    @Test
    void changesRequestedByOtherSitesAreRefused() throws Exception {
        String cookies = session("admin");
        String self = "http://localhost:" + server.port();

        assertEquals(403, send("POST", "/api/scan/url", cookies, SCAN, "Sec-Fetch-Site", "same-site").status());
        assertEquals(403, send("POST", "/api/scan/url", cookies, SCAN, "Origin", "http://localhost:3000").status());
        assertEquals(403, send("POST", "/api/scan/url", cookies, SCAN, "Origin", "null").status());
        assertEquals(403, login("bob", PASSWORD, "Origin", "http://evil.example").status());
        assertEquals(200, send("POST", "/api/scan/url", cookies, SCAN, "Origin", self).status());
        assertEquals(200, send("POST", "/api/scan/url", cookies, SCAN, "Sec-Fetch-Site", "same-origin",
                "Origin", "http://localhost:5173").status(), "the Vite dev server's proxy");
        // The browser extension is another origin by nature, and has the key.
        assertEquals(200, send("POST", "/api/scan/url", null, SCAN, "X-API-Key", KEY,
                "Origin", "chrome-extension://abcdef").status());
    }

    @Test
    void withoutAccountsTheServerBehavesAsBefore() throws Exception {
        server.stop();
        server = newServer().start(0);
        assertEquals(401, send("GET", "/api/history", null, null).status());
        assertEquals(503, send("POST", "/api/auth/login", null, "{}", "X-API-Key", KEY).status());
    }
}
