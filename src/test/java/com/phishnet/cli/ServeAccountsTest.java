package com.phishnet.cli;

import com.phishnet.auth.UserStore;
import com.phishnet.feeds.FakeFeedFetcher;
import com.phishnet.feeds.FeedCache;
import com.phishnet.feeds.ThreatFeedService;
import com.phishnet.history.HistoryDatabase;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** How {@code phishnet serve} sets up the first admin account when it starts. */
class ServeAccountsTest {

    private static final String PASSWORD = "a good password";

    @TempDir
    Path tempDir;

    private final Map<String, String> env = new HashMap<>();
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();
    private ServeCommand command;

    @AfterEach
    void stop() {
        if (command != null && command.startedServer() != null) {
            command.startedServer().stop();
        }
    }

    private int serve(AdminSetup.Terminal terminal, String... extra) {
        stop();
        out.reset();
        err.reset();
        PrintStream stdout = new PrintStream(out, true, StandardCharsets.UTF_8);
        PrintStream stderr = new PrintStream(err, true, StandardCharsets.UTF_8);
        command = new ServeCommand(stdout, stderr, (server, query, timeout) -> {
            throw new IOException("network disabled in tests");
        }, settings -> new ThreatFeedService(settings, new FeedCache(tempDir.resolve("feeds")),
                new FakeFeedFetcher(), Clock.systemUTC()), env, terminal);
        List<String> args = new ArrayList<>(List.of("--port", "0", "--no-whois", "--no-dashboard",
                "--history-db", databaseFile().toString(), "--api-key-file", tempDir.resolve("api-key").toString()));
        args.addAll(Arrays.asList(extra));
        CommandLine cmd = new CommandLine(command);
        cmd.setErr(new PrintWriter(stderr, true, StandardCharsets.UTF_8));
        return cmd.execute(args.toArray(String[]::new));
    }

    private Path databaseFile() {
        return tempDir.resolve("history.db");
    }

    private List<String> usernames() throws Exception {
        return new UserStore(new HistoryDatabase(databaseFile(), false, System.err), Clock.systemUTC())
                .list().stream().map(user -> user.username() + ":" + user.role().id()).toList();
    }

    @Test
    void theFirstRunInATerminalOffersAnAdminAccount() throws Exception {
        assertEquals(0, serve(new FakeTerminal("alice", PASSWORD, PASSWORD)), err.toString());
        assertEquals(List.of("alice:admin"), usernames());

        FakeTerminal second = new FakeTerminal("mallory", PASSWORD, PASSWORD);
        assertEquals(0, serve(second));
        assertEquals(List.of(), second.masked, "only asked while there are no accounts");
    }

    @Test
    void withoutATerminalNothingIsAskedOrCreated() {
        assertEquals(0, serve(null), err.toString());
        assertFalse(Files.exists(databaseFile()));
        assertFalse(Files.exists(tempDir.resolve("session-secret")));
    }

    @Test
    void decliningStartsTheServerAndIsRemembered() {
        assertEquals(0, serve(new FakeTerminal("")), err.toString());
        assertNotNull(command.startedServer());
        assertFalse(Files.exists(databaseFile()));

        FakeTerminal second = new FakeTerminal("alice");
        assertEquals(0, serve(second));
        assertEquals(List.of(), second.masked);
    }

    @Test
    void theEnvironmentCreatesTheFirstAdminOnly() throws Exception {
        env.put(AdminSetup.USERNAME_ENV, "alice");
        env.put(AdminSetup.PASSWORD_ENV, PASSWORD);
        assertEquals(0, serve(null), err.toString());
        env.put(AdminSetup.USERNAME_ENV, "bob");
        assertEquals(0, serve(null), err.toString());

        assertEquals(List.of("alice:admin"), usernames());
        assertFalse((out.toString() + err).contains(PASSWORD));
    }

    @Test
    void anUnusableEnvironmentPasswordStopsTheStart() {
        env.put(AdminSetup.USERNAME_ENV, "alice");
        env.put(AdminSetup.PASSWORD_ENV, "short");

        assertEquals(1, serve(null));
        assertTrue(err.toString().contains("at least 8 characters"), err.toString());
        assertNull(command.startedServer());
    }

    @Test
    void createAdminAddsAnotherAdminAnyTime() throws Exception {
        serve(new FakeTerminal("alice", PASSWORD, PASSWORD));
        assertEquals(0, serve(new FakeTerminal("bob", PASSWORD, PASSWORD), "--create-admin"), err.toString());
        assertEquals(List.of("alice:admin", "bob:admin"), usernames());

        assertEquals(1, serve(new FakeTerminal(""), "--create-admin"));
        assertNull(command.startedServer());
    }

    @Test
    void createAdminNeedsATerminalAndAuthentication() {
        assertEquals(2, serve(null, "--create-admin"));
        assertTrue(err.toString().contains(AdminSetup.PASSWORD_ENV), err.toString());
        assertEquals(2, serve(new FakeTerminal("alice", PASSWORD, PASSWORD), "--create-admin", "--no-auth"));
        assertFalse(Files.exists(databaseFile()));
    }

    @Test
    void noAuthNeverAsks() {
        FakeTerminal terminal = new FakeTerminal("alice", PASSWORD, PASSWORD);
        assertEquals(0, serve(terminal, "--no-auth"), err.toString());
        assertEquals(List.of(), terminal.masked);
    }
}
