package com.phishnet.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.phishnet.auth.AccountService;
import com.phishnet.auth.User;
import com.phishnet.i18n.Text;
import io.javalin.http.Context;
import io.javalin.http.HttpStatus;

import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.Map;

/** The login endpoints ({@code /api/auth/...}), on top of {@link AccountService}. */
final class AccountsApi {

    private final AccountService accounts;

    AccountsApi(AccountService accounts) {
        this.accounts = accounts;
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
