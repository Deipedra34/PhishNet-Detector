package com.phishnet.auth;

import com.phishnet.history.HistoryDatabase;
import com.phishnet.history.HistoryFilter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** The account tables, in a real SQLite file under a temp directory. */
class UserStoreTest {

    private static final Instant NOW = Instant.parse("2027-01-01T10:00:00Z");

    @TempDir
    Path tempDir;

    private Path file;
    private HistoryDatabase database;
    private UserStore store;

    @BeforeEach
    void open() {
        file = tempDir.resolve("data").resolve("history.db");
        database = new HistoryDatabase(file, true, System.err);
        store = storeAt(NOW);
    }

    private UserStore storeAt(Instant now) {
        return new UserStore(database, Clock.fixed(now, ZoneOffset.UTC));
    }

    private long query(String sql) throws Exception {
        try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement statement = conn.createStatement();
             ResultSet rows = statement.executeQuery(sql)) {
            return rows.next() ? rows.getLong(1) : -1;
        }
    }

    @Test
    void readingCreatesNothing() throws Exception {
        assertFalse(store.hasUsers());
        assertEquals(List.of(), store.list());
        assertEquals(Optional.empty(), store.find(1));
        assertEquals(Optional.empty(), store.findCredentials("alice"));
        assertFalse(Files.exists(file));
    }

    @Test
    void aDatabaseWithoutAccountsIsLeftAsItWas() throws Exception {
        try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + tempDir.resolve("old.db"))) {
            conn.createStatement().execute("PRAGMA user_version = 1");
        }
        file = tempDir.resolve("old.db");
        UserStore old = new UserStore(new HistoryDatabase(file, true, System.err), Clock.systemUTC());

        assertFalse(old.hasUsers());
        assertEquals(1, query("PRAGMA user_version"));
        assertEquals(0, query("SELECT COUNT(*) FROM sqlite_master WHERE name = 'users'"));

        old.create("alice", "hash", Role.ADMIN);
        assertEquals(2, query("PRAGMA user_version"));
        assertTrue(old.hasUsers());
    }

    @Test
    void createdAccountsCanBeFoundAgain() throws Exception {
        User alice = store.create("alice", "hash-a", Role.ADMIN);
        store.create("bob", "hash-b", Role.USER);

        assertEquals(new User(alice.id(), "alice", Role.ADMIN, false, NOW, null), alice);
        assertEquals(Optional.of(alice), store.find(alice.id()));
        assertEquals("hash-a", store.findCredentials("ALICE").orElseThrow().passwordHash());
        assertEquals(List.of("alice", "bob"), store.list().stream().map(User::username).toList());
        assertFalse(store.findCredentials("alice").orElseThrow().toString().contains("hash-a"));
        assertEquals(List.of(), database.search(new HistoryFilter(null, null, null, null, null, 0, 0)));
    }

    @Test
    void usernamesAreUniqueWhateverTheirCase() throws Exception {
        store.create("alice", "hash", Role.USER);

        AccountException e = assertThrows(AccountException.class, () -> store.create("Alice", "other", Role.ADMIN));
        assertEquals(AccountException.Kind.CONFLICT, e.kind());
        assertEquals("hash", store.findCredentials("alice").orElseThrow().passwordHash());
        assertEquals(1, store.list().size());
    }

    @Test
    void lastLoginIsRecorded() throws Exception {
        long id = store.create("alice", "hash", Role.USER).id();
        assertNull(store.find(id).orElseThrow().lastLoginAt());

        Instant later = NOW.plusSeconds(60);
        storeAt(later).recordLogin(id);
        assertEquals(later, store.find(id).orElseThrow().lastLoginAt());
    }

    @Test
    void updateChangesOnlyWhatItIsGiven() throws Exception {
        store.create("admin", "hash", Role.ADMIN);
        long id = store.create("bob", "hash-b", Role.USER).id();

        assertEquals(Role.ADMIN, store.update(id, Role.ADMIN, null, null).role());
        assertTrue(store.update(id, null, true, null).disabled());
        store.update(id, null, null, "new-hash");

        UserStore.Credentials bob = store.findCredentials("bob").orElseThrow();
        assertEquals(Role.ADMIN, bob.user().role());
        assertTrue(bob.user().disabled());
        assertEquals("new-hash", bob.passwordHash());
        assertFalse(store.update(id, null, false, null).disabled());
    }

    @Test
    void updatingAnUnknownUserIsNotFound() throws Exception {
        store.create("admin", "hash", Role.ADMIN);
        assertEquals(AccountException.Kind.NOT_FOUND,
                assertThrows(AccountException.class, () -> store.update(99, Role.USER, null, null)).kind());
    }

    @Test
    void theLastEnabledAdminStays() throws Exception {
        long first = store.create("first", "hash", Role.ADMIN).id();
        long second = store.create("second", "hash", Role.ADMIN).id();
        store.update(second, null, true, null);

        for (Executable change : List.<Executable>of(
                () -> store.update(first, Role.USER, null, null), () -> store.update(first, null, true, null))) {
            assertEquals(AccountException.Kind.CONFLICT, assertThrows(AccountException.class, change::run).kind());
        }
        assertEquals("new", resetPassword(first), "a change that keeps the admin is fine");

        store.update(second, null, false, null);
        assertEquals(Role.USER, store.update(first, Role.USER, null, null).role());
    }

    private interface Executable {
        void run() throws Exception;
    }

    private String resetPassword(long id) throws Exception {
        store.update(id, null, null, "new");
        return store.findCredentials("first").orElseThrow().passwordHash();
    }

    @Test
    void onlyTheOwnerCanReadAFileWithPasswordHashes() throws Exception {
        assumeTrue(tempDir.getFileSystem().supportedFileAttributeViews().contains("posix"));
        store.create("alice", "hash", Role.ADMIN);
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
    }

    @Test
    void sessionsLastUntilTheyExpireOrAreDeleted() throws Exception {
        User alice = store.create("alice", "hash", Role.USER);
        store.createSession("s1", alice.id(), NOW.plusSeconds(60));
        store.createSession("s2", alice.id(), NOW.plusSeconds(600));

        assertEquals(Optional.of(alice), store.findSessionUser("s1"));
        assertEquals(Optional.empty(), store.findSessionUser("unknown"));
        assertEquals(Optional.empty(), storeAt(NOW.plusSeconds(60)).findSessionUser("s1"));

        store.deleteSession("s2");
        assertEquals(Optional.empty(), store.findSessionUser("s2"));

        storeAt(NOW.plusSeconds(61)).createSession("s3", alice.id(), NOW.plusSeconds(600));
        assertEquals(1, query("SELECT COUNT(*) FROM user_sessions"), "expired sessions are removed");
    }

    @Test
    void disablingOrANewPasswordEndsSessionsButANewRoleDoesNot() throws Exception {
        store.create("admin", "hash", Role.ADMIN);
        long id = store.create("bob", "hash", Role.USER).id();

        store.createSession("s1", id, NOW.plusSeconds(60));
        store.update(id, Role.ADMIN, null, null);
        assertEquals(Role.ADMIN, store.findSessionUser("s1").orElseThrow().role());

        store.update(id, null, null, "new-hash");
        assertEquals(Optional.empty(), store.findSessionUser("s1"));

        store.createSession("s2", id, NOW.plusSeconds(60));
        store.update(id, null, true, null);
        store.update(id, null, false, null);
        assertEquals(Optional.empty(), store.findSessionUser("s2"), "enabling again doesn't bring sessions back");
    }
}
