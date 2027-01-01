package com.phishnet.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.phishnet.auth.AccountException;
import com.phishnet.auth.AccountService;
import com.phishnet.auth.Role;
import com.phishnet.auth.User;
import com.phishnet.i18n.Text;
import io.javalin.http.Context;
import io.javalin.http.HttpStatus;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The login endpoints ({@code /api/auth/...}) and user management ({@code /api/users}), on
 * top of {@link AccountService}.
 */
final class AccountsApi {

    /** Where a request's user is kept once looked up. */
    private static final String USER_ATTRIBUTE = "phishnet.user";

    private final AccountService accounts;
    /** Deliberately much stricter than the scan limit: nobody types passwords this fast. */
    private final RateLimiter loginLimiter;

    AccountsApi(AccountService accounts, RateLimiter loginLimiter) {
        this.accounts = accounts;
        this.loginLimiter = loginLimiter;
    }

    // --- login ------------------------------------------------------------------

    /** Checks the username and password, and sets the session cookies. */
    Map<String, Object> login(Context ctx, JsonNode body) throws SQLException {
        String username = ApiServer.requiredText(body, "username");
        AccountService.Session session = accounts.login(username, requiredPassword(body))
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, Text.of("api.error.loginFailed")));
        SessionCookies.set(ctx, session);
        return describe(session.user());
    }

    /**
     * Counts a login attempt, right or wrong, against the client's allowance.
     *
     * @return 0 if it may go ahead, else the seconds to wait
     */
    long loginRetryAfterSeconds(Context ctx) {
        return loginLimiter.tryAcquire(ctx.ip()).retryAfterSeconds();
    }

    int loginAttemptsPerMinute() {
        return loginLimiter.requestsPerMinute();
    }

    /** Exchanges the refresh cookie for a new access cookie. */
    Map<String, Object> refresh(Context ctx) throws SQLException {
        AccountService.Session session = accounts.refresh(ctx.cookie(SessionCookies.REFRESH))
                .orElseThrow(AccountsApi::loginRequired);
        SessionCookies.setAccess(ctx, session);
        return describe(session.user());
    }

    /** Ends the session and clears its cookies. Fine to call without one. */
    Map<String, Object> logout(Context ctx) throws SQLException {
        accounts.logout(ctx.cookie(SessionCookies.ACCESS), ctx.cookie(SessionCookies.REFRESH));
        SessionCookies.clear(ctx);
        return Map.of("status", "ok");
    }

    /** Whether there is anyone to log in as, so the dashboard knows which screen to show. */
    Map<String, Object> status() throws SQLException {
        return Map.of("accountsEnabled", accounts.store().hasUsers());
    }

    Map<String, Object> me(Context ctx) throws SQLException {
        return describe(currentUser(ctx).orElseThrow(AccountsApi::loginRequired));
    }

    /** The user whose session cookie the request carries, if it is a valid one. */
    Optional<User> currentUser(Context ctx) throws SQLException {
        User known = ctx.attribute(USER_ATTRIBUTE);
        if (known != null) {
            return Optional.of(known);
        }
        Optional<User> user = accounts.authenticate(ctx.cookie(SessionCookies.ACCESS));
        user.ifPresent(found -> ctx.attribute(USER_ATTRIBUTE, found));
        return user;
    }

    private static ApiException loginRequired() {
        return new ApiException(HttpStatus.UNAUTHORIZED, Text.of("api.error.loginRequired"));
    }

    // --- user management ----------------------------------------------------------

    /** Refuses anyone but a logged-in admin - the API key included, as it isn't anybody's account. */
    void requireAdmin(Context ctx) throws SQLException {
        if (currentUser(ctx).filter(User::isAdmin).isEmpty()) {
            throw new ApiException(HttpStatus.FORBIDDEN, Text.of("api.error.adminOnly"));
        }
    }

    Map<String, Object> list() throws SQLException {
        List<Map<String, Object>> users = new ArrayList<>();
        for (User user : accounts.store().list()) {
            users.add(describe(user));
        }
        return Map.of("users", users);
    }

    /** {@code {"username", "password", "role"}}; the role defaults to {@code user}. */
    Map<String, Object> create(JsonNode body) throws SQLException {
        String username = ApiServer.requiredText(body, "username");
        String password = requiredPassword(body);
        Role role = body.hasNonNull("role") ? role(body) : Role.USER;
        try {
            return describe(accounts.createUser(username, password, role));
        } catch (AccountException e) {
            throw refused(e);
        }
    }

    /** Any of {@code {"role", "disabled", "password"}}; what is left out stays as it is. */
    Map<String, Object> update(Context ctx, JsonNode body) throws SQLException {
        Role role = body.hasNonNull("role") ? role(body) : null;
        String password = body.hasNonNull("password") ? requiredPassword(body) : null;
        Boolean disabled = null;
        if (body.hasNonNull("disabled")) {
            if (!body.get("disabled").isBoolean()) {
                throw ApiException.badRequest("api.error.fieldNotBoolean", "disabled");
            }
            disabled = body.get("disabled").booleanValue();
        }
        if (role == null && password == null && disabled == null) {
            throw ApiException.badRequest("api.error.nothingToChange");
        }
        return change(ctx, role, disabled, password);
    }

    private Map<String, Object> change(Context ctx, Role role, Boolean disabled, String password)
            throws SQLException {
        long id;
        try {
            id = Long.parseLong(ctx.pathParam("id"));
        } catch (NumberFormatException e) {
            throw new ApiException(HttpStatus.NOT_FOUND, Text.of("account.error.notFound", ctx.pathParam("id")));
        }
        try {
            return describe(accounts.updateUser(id, role, disabled, password));
        } catch (AccountException e) {
            throw refused(e);
        }
    }

    /** Disables the account. Its row is kept, so the username can't be taken by someone else. */
    Map<String, Object> disable(Context ctx) throws SQLException {
        return change(ctx, null, true, null);
    }

    private static Role role(JsonNode body) {
        Role role = Role.fromId(ApiServer.requiredText(body, "role"));
        if (role == null) {
            throw ApiException.badRequest("api.error.roleUnknown", Role.ADMIN.id(), Role.USER.id());
        }
        return role;
    }

    private static ApiException refused(AccountException e) {
        HttpStatus status = switch (e.kind()) {
            case INVALID -> HttpStatus.BAD_REQUEST;
            case CONFLICT -> HttpStatus.CONFLICT;
            case NOT_FOUND -> HttpStatus.NOT_FOUND;
        };
        return new ApiException(status, e.text());
    }

    // --- shared -------------------------------------------------------------------

    /** Like {@link ApiServer#requiredText}, but keeps spaces: they may be part of the password. */
    private static String requiredPassword(JsonNode body) {
        ApiServer.requiredText(body, "password");
        return body.get("password").textValue();
    }

    private static Map<String, Object> describe(User user) {
        Map<String, Object> json = new LinkedHashMap<>();
        json.put("id", user.id());
        json.put("username", user.username());
        json.put("role", user.role().id());
        json.put("disabled", user.disabled());
        json.put("createdAt", user.createdAt().toString());
        json.put("lastLoginAt", user.lastLoginAt() == null ? null : user.lastLoginAt().toString());
        return json;
    }
}
