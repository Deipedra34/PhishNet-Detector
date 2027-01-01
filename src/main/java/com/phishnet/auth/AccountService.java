package com.phishnet.auth;

import com.phishnet.history.HistoryDatabase;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.function.Supplier;

/** User accounts and their login sessions, on top of {@link UserStore} and {@link SessionTokens}. */
public final class AccountService {

    /** How long an access token is good for. */
    public static final Duration ACCESS_LIFETIME = Duration.ofMinutes(15);

    /** How long a login lasts; after that the password is needed again. */
    public static final Duration SESSION_LIFETIME = Duration.ofDays(7);

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The tokens handed out for a login. {@link #toString()} never shows them. */
    public record Session(User user, String accessToken, String refreshToken) {
        @Override
        public String toString() {
            return "Session[user=" + user + ", tokens=<redacted>]";
        }
    }

    private final UserStore store;
    private final Supplier<byte[]> secret;
    private final PasswordHasher hasher;
    private final Clock clock;
    /** Checked for unknown usernames, so they take as long to refuse as a wrong password. */
    private final String decoyHash;
    /** Created with the first token, so a server nobody logs in to never writes a secret file. */
    private SessionTokens tokens;

    public AccountService(UserStore store, Supplier<byte[]> secret, PasswordHasher hasher, Clock clock) {
        this.store = store;
        this.secret = secret;
        this.hasher = hasher;
        this.clock = clock;
        this.decoyHash = hasher.hash("no such user");
    }

    /** The accounts in {@code database}, with the session secret kept next to the database file. */
    public static AccountService of(HistoryDatabase database) {
        Path secretFile = database.file().resolveSibling(SessionSecret.FILE_NAME);
        return new AccountService(new UserStore(database, Clock.systemUTC()), () -> {
            try {
                return SessionSecret.loadOrCreate(secretFile);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }, new PasswordHasher(), Clock.systemUTC());
    }

    public UserStore store() {
        return store;
    }

    /** Adds an account after checking its username and password against {@link AccountRules}. */
    public User createUser(String username, String password, Role role) throws SQLException, AccountException {
        AccountRules.checkUsername(username);
        AccountRules.checkPassword(password);
        return store.create(username, hasher.hash(password), role);
    }

    /** Changes an account (see {@link UserStore#update}); {@code null} leaves a part as it is. */
    public User updateUser(long id, Role role, Boolean disabled, String password)
            throws SQLException, AccountException {
        if (password != null) {
            AccountRules.checkPassword(password);
        }
        return store.update(id, role, disabled, password == null ? null : hasher.hash(password));
    }

    /**
     * Starts a session. Empty if the login is refused, without saying why: an unknown user, a
     * wrong password, and a disabled account look the same from outside.
     */
    public Optional<Session> login(String username, String password) throws SQLException {
        Optional<UserStore.Credentials> account = store.findCredentials(username);
        boolean correct = hasher.matches(password, account.map(UserStore.Credentials::passwordHash).orElse(decoyHash));
        if (account.isEmpty() || !correct || account.get().user().disabled()) {
            return Optional.empty();
        }
        User user = account.get().user();
        String sessionId = newSessionId();
        Instant expiresAt = clock.instant().plus(SESSION_LIFETIME);
        store.createSession(sessionId, user.id(), expiresAt);
        store.recordLogin(user.id());
        return Optional.of(new Session(user, accessToken(sessionId, user, expiresAt),
                tokens().issue(SessionTokens.Kind.REFRESH, sessionId, user, expiresAt)));
    }

    /** The user an access token belongs to, as the account is right now (role changes included). */
    public Optional<User> authenticate(String accessToken) throws SQLException {
        return userOf(SessionTokens.Kind.ACCESS, accessToken);
    }

    private Optional<User> userOf(SessionTokens.Kind kind, String token) throws SQLException {
        if (token == null) {
            return Optional.empty();
        }
        Optional<SessionTokens.Verified> verified = tokens().verify(kind, token);
        return verified.isEmpty() ? Optional.empty() : store.findSessionUser(verified.get().sessionId());
    }

    /**
     * A new access token for a session that is still good. The refresh token stays the same:
     * it doesn't extend the session past {@link #SESSION_LIFETIME}.
     */
    public Optional<Session> refresh(String refreshToken) throws SQLException {
        Optional<User> user = userOf(SessionTokens.Kind.REFRESH, refreshToken);
        if (user.isEmpty()) {
            return Optional.empty();
        }
        SessionTokens.Verified session = tokens().verify(SessionTokens.Kind.REFRESH, refreshToken).orElseThrow();
        return Optional.of(new Session(user.get(),
                accessToken(session.sessionId(), user.get(), session.expiresAt()), refreshToken));
    }

    /** Ends the session either token belongs to, so copies of its tokens stop working too. */
    public void logout(String accessToken, String refreshToken) throws SQLException {
        end(SessionTokens.Kind.ACCESS, accessToken);
        end(SessionTokens.Kind.REFRESH, refreshToken);
    }

    private void end(SessionTokens.Kind kind, String token) throws SQLException {
        if (token == null) {
            return;
        }
        Optional<SessionTokens.Verified> verified = tokens().verify(kind, token);
        if (verified.isPresent()) {
            store.deleteSession(verified.get().sessionId());
        }
    }

    private String accessToken(String sessionId, User user, Instant sessionEnd) {
        Instant expiresAt = clock.instant().plus(ACCESS_LIFETIME);
        return tokens().issue(SessionTokens.Kind.ACCESS, sessionId, user,
                expiresAt.isBefore(sessionEnd) ? expiresAt : sessionEnd);
    }

    private synchronized SessionTokens tokens() {
        if (tokens == null) {
            tokens = new SessionTokens(secret.get(), clock);
        }
        return tokens;
    }

    private static String newSessionId() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
