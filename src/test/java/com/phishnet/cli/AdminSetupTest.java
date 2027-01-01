package com.phishnet.cli;

import com.phishnet.auth.AccountException;
import com.phishnet.auth.AccountService;
import com.phishnet.auth.PasswordHasher;
import com.phishnet.auth.User;
import com.phishnet.auth.UserStore;
import com.phishnet.history.HistoryDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The questions that create the first admin, answered by a {@link FakeTerminal}. */
class AdminSetupTest {

    @TempDir
    Path tempDir;

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private AccountService accounts;
    private AdminSetup setup;
    private Path skipped;

    @BeforeEach
    void open() {
        HistoryDatabase database = new HistoryDatabase(tempDir.resolve("history.db"), false, System.err);
        accounts = new AccountService(new UserStore(database, Clock.systemUTC()), () -> new byte[32],
                new PasswordHasher(4), Clock.systemUTC());
        setup = new AdminSetup(accounts, new PrintStream(out, true, StandardCharsets.UTF_8));
        skipped = tempDir.resolve("state").resolve(AdminSetup.SKIPPED_FILE_NAME);
    }

    private String output() {
        return out.toString(StandardCharsets.UTF_8);
    }

    @Test
    void createsAnAdminWithAHiddenPassword() throws Exception {
        FakeTerminal terminal = new FakeTerminal("alice", "a good password", "a good password");

        User admin = setup.offer(terminal, skipped);

        assertTrue(admin.isAdmin());
        assertEquals(List.of(false, true, true), terminal.masked);
        assertTrue(accounts.login("alice", "a good password").isPresent());
        assertTrue(output().contains("Created the admin account \"alice\"."), output());
        assertFalse(output().contains("a good password"));
        assertFalse(Files.exists(skipped));
    }

    @Test
    void asksAgainUntilTheAnswersAreUsable() throws Exception {
        setup.prompt(new FakeTerminal("not valid", "alice", "short",
                "a good password", "a typo password", "a good password", "a good password"));

        assertTrue(output().contains("The username may only contain"), output());
        assertTrue(output().contains("at least 8 characters"), output());
        assertTrue(output().contains("The passwords don't match."), output());
        assertTrue(accounts.login("alice", "a good password").isPresent());
    }

    @Test
    void decliningIsRememberedAndCreatesNoAccount() throws Exception {
        assertNull(setup.offer(new FakeTerminal(""), skipped));
        assertTrue(Files.exists(skipped));
        assertFalse(accounts.store().hasUsers());

        FakeTerminal again = new FakeTerminal("alice");
        assertNull(setup.offer(again, skipped));
        assertEquals(List.of(), again.masked, "not asked a second time");
    }

    @Test
    void endOfInputCreatesNothing() throws Exception {
        assertNull(setup.prompt(new FakeTerminal("alice")));
        assertNull(setup.prompt(new FakeTerminal("alice", "a good password")));
        assertFalse(accounts.store().hasUsers());
    }

    @Test
    void theEnvironmentCanSupplyTheAdmin() throws Exception {
        assertNull(setup.fromEnvironment(Map.of(AdminSetup.USERNAME_ENV, "alice")));
        assertThrows(AccountException.class, () -> setup.fromEnvironment(
                Map.of(AdminSetup.USERNAME_ENV, "alice", AdminSetup.PASSWORD_ENV, "short")));
        assertTrue(setup.fromEnvironment(
                Map.of(AdminSetup.USERNAME_ENV, "alice", AdminSetup.PASSWORD_ENV, "a good password")).isAdmin());
    }
}
