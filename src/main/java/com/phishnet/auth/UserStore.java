package com.phishnet.auth;

import com.phishnet.history.HistoryDatabase;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * The user accounts, in the {@code users} table of the scan history's SQLite database.
 * Nothing is created there until the first account is, so a database without accounts
 * stays exactly as it was.
 */
public final class UserStore {

    /** An account together with its password hash, for checking a login. */
    public record Credentials(User user, String passwordHash) {
        @Override
        public String toString() {
            return "Credentials[user=" + user + ", passwordHash=<redacted>]";
        }
    }

    private static final String COLUMNS =
            "users.id, users.username, users.role, users.disabled, users.created_at, users.last_login_at";

    private final HistoryDatabase database;
    private final Clock clock;

    public UserStore(HistoryDatabase database, Clock clock) {
        this.database = database;
        this.clock = clock;
    }

    /** Whether any account exists, disabled ones included. */
    public boolean hasUsers() throws SQLException {
        try (Connection conn = database.openAccounts(false)) {
            if (conn == null) {
                return false;
            }
            try (PreparedStatement query = conn.prepareStatement("SELECT 1 FROM users LIMIT 1");
                 ResultSet rows = query.executeQuery()) {
                return rows.next();
            }
        }
    }

    /**
     * Adds an account.
     *
     * @throws AccountException if the username is taken (upper and lower case count as the same)
     */
    public User create(String username, String passwordHash, Role role) throws SQLException, AccountException {
        Instant createdAt = now();
        try (Connection conn = database.openAccounts(true);
             PreparedStatement insert = conn.prepareStatement(
                     "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?) "
                             + "ON CONFLICT (username) DO NOTHING RETURNING id")) {
            insert.setString(1, username);
            insert.setString(2, passwordHash);
            insert.setString(3, role.id());
            insert.setString(4, createdAt.toString());
            try (ResultSet rows = insert.executeQuery()) {
                if (!rows.next()) {
                    throw new AccountException(AccountException.Kind.CONFLICT, "account.error.usernameTaken", username);
                }
                return new User(rows.getLong(1), username, role, false, createdAt, null);
            }
        }
    }

    public Optional<User> find(long id) throws SQLException {
        try (Connection conn = database.openAccounts(false)) {
            return conn == null ? Optional.empty() : find(conn, id);
        }
    }

    private static Optional<User> find(Connection conn, long id) throws SQLException {
        try (PreparedStatement query = conn.prepareStatement("SELECT " + COLUMNS + " FROM users WHERE id = ?")) {
            query.setLong(1, id);
            try (ResultSet rows = query.executeQuery()) {
                return rows.next() ? Optional.of(toUser(rows)) : Optional.empty();
            }
        }
    }

    /** The account with this username (in any case) and its password hash. */
    public Optional<Credentials> findCredentials(String username) throws SQLException {
        try (Connection conn = database.openAccounts(false)) {
            if (conn == null) {
                return Optional.empty();
            }
            try (PreparedStatement query = conn.prepareStatement(
                    "SELECT " + COLUMNS + ", password_hash FROM users WHERE username = ?")) {
                query.setString(1, username);
                try (ResultSet rows = query.executeQuery()) {
                    return rows.next()
                            ? Optional.of(new Credentials(toUser(rows), rows.getString("password_hash")))
                            : Optional.empty();
                }
            }
        }
    }

    /** Every account, disabled ones included, in username order. */
    public List<User> list() throws SQLException {
        List<User> users = new ArrayList<>();
        try (Connection conn = database.openAccounts(false)) {
            if (conn == null) {
                return users;
            }
            try (Statement statement = conn.createStatement();
                 ResultSet rows = statement.executeQuery("SELECT " + COLUMNS + " FROM users ORDER BY username")) {
                while (rows.next()) {
                    users.add(toUser(rows));
                }
            }
        }
        return users;
    }

    /** Stamps the account's last login with the current time. */
    public void recordLogin(long id) throws SQLException {
        try (Connection conn = database.openAccounts(true);
             PreparedStatement update = conn.prepareStatement("UPDATE users SET last_login_at = ? WHERE id = ?")) {
            update.setString(1, now().toString());
            update.setLong(2, id);
            update.executeUpdate();
        }
    }

    /**
     * Changes an account; a {@code null} argument leaves that part as it is.
     * Disabling an account or changing its password also ends all of its sessions.
     *
     * @throws AccountException if there is no such account, or the change would leave no
     *                          enabled admin to manage the others
     */
    public User update(long id, Role role, Boolean disabled, String passwordHash)
            throws SQLException, AccountException {
        try (Connection conn = database.openAccounts(true)) {
            conn.setAutoCommit(false);
            int changed;
            // The last-admin check is part of the update itself, so two changes made at
            // the same moment can't each see the other admin still there.
            try (PreparedStatement update = conn.prepareStatement("""
                    UPDATE users SET role = COALESCE(?1, role),
                                     disabled = COALESCE(?2, disabled),
                                     password_hash = COALESCE(?3, password_hash)
                    WHERE id = ?4
                      AND (role <> 'admin' OR disabled = 1
                           OR (COALESCE(?1, role) = 'admin' AND COALESCE(?2, disabled) = 0)
                           OR (SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0) > 1)
                    """)) {
                update.setString(1, role == null ? null : role.id());
                update.setObject(2, disabled == null ? null : disabled ? 1 : 0);
                update.setString(3, passwordHash);
                update.setLong(4, id);
                changed = update.executeUpdate();
            }
            if (changed > 0 && (Boolean.TRUE.equals(disabled) || passwordHash != null)) {
                try (PreparedStatement delete = conn.prepareStatement("DELETE FROM user_sessions WHERE user_id = ?")) {
                    delete.setLong(1, id);
                    delete.executeUpdate();
                }
            }
            conn.commit();
            User user = find(conn, id).orElseThrow(
                    () -> new AccountException(AccountException.Kind.NOT_FOUND, "account.error.notFound", id));
            if (changed == 0) {
                throw new AccountException(AccountException.Kind.CONFLICT, "account.error.lastAdmin");
            }
            return user;
        }
    }

    // --- sessions ---------------------------------------------------------------

    /** Records a login session, and forgets the ones that have expired. */
    public void createSession(String sessionId, long userId, Instant expiresAt) throws SQLException {
        try (Connection conn = database.openAccounts(true)) {
            try (PreparedStatement prune = conn.prepareStatement("DELETE FROM user_sessions WHERE expires_at <= ?")) {
                prune.setLong(1, clock.instant().getEpochSecond());
                prune.executeUpdate();
            }
            try (PreparedStatement insert = conn.prepareStatement(
                    "INSERT INTO user_sessions (id, user_id, expires_at) VALUES (?, ?, ?)")) {
                insert.setString(1, sessionId);
                insert.setLong(2, userId);
                insert.setLong(3, expiresAt.getEpochSecond());
                insert.executeUpdate();
            }
        }
    }

    /** The user of a session that hasn't ended or expired, unless the account has been disabled. */
    public Optional<User> findSessionUser(String sessionId) throws SQLException {
        try (Connection conn = database.openAccounts(false)) {
            if (conn == null) {
                return Optional.empty();
            }
            try (PreparedStatement query = conn.prepareStatement("SELECT " + COLUMNS
                    + " FROM user_sessions JOIN users ON users.id = user_sessions.user_id"
                    + " WHERE user_sessions.id = ? AND user_sessions.expires_at > ? AND users.disabled = 0")) {
                query.setString(1, sessionId);
                query.setLong(2, clock.instant().getEpochSecond());
                try (ResultSet rows = query.executeQuery()) {
                    return rows.next() ? Optional.of(toUser(rows)) : Optional.empty();
                }
            }
        }
    }

    public void deleteSession(String sessionId) throws SQLException {
        try (Connection conn = database.openAccounts(false)) {
            if (conn == null) {
                return;
            }
            try (PreparedStatement delete = conn.prepareStatement("DELETE FROM user_sessions WHERE id = ?")) {
                delete.setString(1, sessionId);
                delete.executeUpdate();
            }
        }
    }

    // --- internals --------------------------------------------------------------

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MILLIS);
    }

    private static User toUser(ResultSet rows) throws SQLException {
        String lastLogin = rows.getString("last_login_at");
        // Anything unexpected in a hand-edited row gets the lesser role.
        Role role = Role.fromId(rows.getString("role"));
        return new User(rows.getLong("id"), rows.getString("username"), role == null ? Role.USER : role,
                rows.getInt("disabled") != 0, Instant.parse(rows.getString("created_at")),
                lastLogin == null ? null : Instant.parse(lastLogin));
    }
}
