package com.phishnet.auth;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;

/**
 * Issues the signed JWTs (HMAC-SHA-256) behind a login session.
 * A token only names the
 * session; whether that session is still good is looked up in {@link UserStore}.
 */
public final class SessionTokens {

    /** What a token is good for; one kind is never accepted as the other. */
    public enum Kind {
        /** Sent with every request; short-lived. */
        ACCESS,
        /** Only exchanged for a new access token. */
        REFRESH
    }

    private static final String ISSUER = "phishnet";
    private static final String KIND_CLAIM = "kind";

    private final SecretKey key;
    private final Clock clock;

    /** @param secret the signing secret, at least 32 bytes */
    public SessionTokens(byte[] secret, Clock clock) {
        this.key = Keys.hmacShaKeyFor(secret);
        this.clock = clock;
    }

    public String issue(Kind kind, String sessionId, User user, Instant expiresAt) {
        return Jwts.builder()
                .issuer(ISSUER)
                .subject(Long.toString(user.id()))
                .id(sessionId)
                .claim(KIND_CLAIM, kind.name())
                .issuedAt(Date.from(clock.instant()))
                .expiration(Date.from(expiresAt))
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }
}
