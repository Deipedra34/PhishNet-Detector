package com.phishnet.auth;

import com.phishnet.history.HistoryDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Logging in, staying logged in, and logging out, without HTTP. */
class AccountServiceTest {

    private static final Instant NOW = Instant.parse("2027-01-01T10:00:00Z");
    private static final String PASSWORD = "correct horse battery";

    @TempDir
    Path tempDir;

    private AccountService accounts;
    private User alice;

    @BeforeEach
    void createAlice() throws Exception {
        accounts = at(NOW);
        alice = accounts.createUser("alice", PASSWORD, Role.ADMIN);
    }

    /** The same accounts at another time. */
    private AccountService at(Instant now) {
        Clock clock = Clock.fixed(now, ZoneOffset.UTC);
        HistoryDatabase database = new HistoryDatabase(tempDir.resolve("history.db"), false, System.err);
        return new AccountService(new UserStore(database, clock), () -> new byte[32], new PasswordHasher(4), clock);
    }

    @Test
    void passwordsAreStoredHashed() throws Exception {
        String hash = accounts.store().findCredentials("alice").orElseThrow().passwordHash();
        assertTrue(hash.startsWith("$2a$"), hash);
    }

    @Test
    void accountsMustFollowTheRules() {
        assertThrows(AccountException.class, () -> accounts.createUser("bob", "short", Role.USER));
        assertThrows(AccountException.class, () -> accounts.createUser("no spaces", PASSWORD, Role.USER));
        assertThrows(AccountException.class, () -> accounts.updateUser(alice.id(), null, null, "short"));
    }

    @Test
    void theRightPasswordStartsASession() throws Exception {
        AccountService.Session session = accounts.login("Alice", PASSWORD).orElseThrow();

        assertEquals(alice.id(), accounts.authenticate(session.accessToken()).orElseThrow().id());
        assertEquals(NOW, accounts.store().find(alice.id()).orElseThrow().lastLoginAt());
        assertFalse(session.toString().contains(session.accessToken()));
        assertEquals(Optional.empty(), accounts.authenticate(session.refreshToken()));
        assertEquals(Optional.empty(), accounts.authenticate(null));
    }

    @Test
    void wrongUnknownAndDisabledLoginsAreRefusedAlike() throws Exception {
        long bob = accounts.createUser("bob", PASSWORD, Role.USER).id();
        accounts.updateUser(bob, null, true, null);

        assertEquals(Optional.empty(), accounts.login("alice", "wrong password"));
        assertEquals(Optional.empty(), accounts.login("nobody", PASSWORD));
        assertEquals(Optional.empty(), accounts.login("nobody", "no such user"));
        assertEquals(Optional.empty(), accounts.login("bob", PASSWORD));
    }

    @Test
    void accessExpiresSoonAndRefreshRenewsItUntilTheSessionEnds() throws Exception {
        AccountService.Session session = accounts.login("alice", PASSWORD).orElseThrow();

        AccountService later = at(NOW.plus(Duration.ofMinutes(16)));
        assertEquals(Optional.empty(), later.authenticate(session.accessToken()));
        AccountService.Session renewed = later.refresh(session.refreshToken()).orElseThrow();
        assertTrue(later.authenticate(renewed.accessToken()).isPresent());
        assertEquals(Optional.empty(), later.refresh(session.accessToken()), "an access token can't renew itself");

        // Just before the end: the new access token doesn't outlive the session.
        Instant end = NOW.plus(AccountService.SESSION_LIFETIME);
        String last = at(end.minusSeconds(60)).refresh(session.refreshToken()).orElseThrow().accessToken();
        assertTrue(at(end.minusSeconds(1)).authenticate(last).isPresent());
        assertEquals(Optional.empty(), at(end.plusSeconds(1)).authenticate(last));
        assertEquals(Optional.empty(), at(end.plusSeconds(1)).refresh(session.refreshToken()));
    }

    @Test
    void logoutEndsThatSessionOnly() throws Exception {
        AccountService.Session laptop = accounts.login("alice", PASSWORD).orElseThrow();
        AccountService.Session phone = accounts.login("alice", PASSWORD).orElseThrow();

        accounts.logout(null, laptop.refreshToken());

        assertEquals(Optional.empty(), accounts.authenticate(laptop.accessToken()));
        assertEquals(Optional.empty(), accounts.refresh(laptop.refreshToken()));
        assertTrue(accounts.authenticate(phone.accessToken()).isPresent());
        accounts.logout(null, null);
        accounts.logout("garbage", "garbage");
    }

    @Test
    void accountChangesReachOpenSessionsAtOnce() throws Exception {
        long bob = accounts.createUser("bob", PASSWORD, Role.USER).id();
        AccountService.Session session = accounts.login("bob", PASSWORD).orElseThrow();

        accounts.updateUser(bob, Role.ADMIN, null, null);
        assertTrue(accounts.authenticate(session.accessToken()).orElseThrow().isAdmin());

        accounts.updateUser(bob, null, true, null);
        assertEquals(Optional.empty(), accounts.authenticate(session.accessToken()));
        assertEquals(Optional.empty(), accounts.refresh(session.refreshToken()));
    }
}
