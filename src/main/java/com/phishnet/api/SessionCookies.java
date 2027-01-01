package com.phishnet.api;

import com.phishnet.auth.AccountService;
import io.javalin.http.Context;

import java.time.Duration;

/**
 * The cookies that carry a login session. They are HttpOnly, so scripts in the page can't
 * read them, and SameSite=Strict, so other sites' requests don't carry them. Over HTTPS
 * (directly, or as a reverse proxy reports it) they are Secure too.
 */
final class SessionCookies {

    static final String ACCESS = "phishnet_session";
    static final String REFRESH = "phishnet_refresh";

    private SessionCookies() {
    }

    static void set(Context ctx, AccountService.Session session) {
        add(ctx, ACCESS, session.accessToken(), AccountService.ACCESS_LIFETIME);
        add(ctx, REFRESH, session.refreshToken(), AccountService.SESSION_LIFETIME);
    }

    /** Replaces the access token only; the session still ends when it was going to. */
    static void setAccess(Context ctx, AccountService.Session session) {
        add(ctx, ACCESS, session.accessToken(), AccountService.ACCESS_LIFETIME);
    }

    static void clear(Context ctx) {
        add(ctx, ACCESS, "", Duration.ZERO);
        add(ctx, REFRESH, "", Duration.ZERO);
    }

    private static void add(Context ctx, String name, String value, Duration lifetime) {
        boolean https = "https".equals(ctx.scheme()) || "https".equalsIgnoreCase(ctx.header("X-Forwarded-Proto"));
        ctx.res().addHeader("Set-Cookie", name + "=" + value + "; Path=/; Max-Age=" + lifetime.toSeconds()
                + "; HttpOnly; SameSite=Strict" + (https ? "; Secure" : ""));
    }
}
