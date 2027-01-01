package com.phishnet.auth;

import java.time.Instant;

/**
 * A user account, without its password hash.
 *
 * @param lastLoginAt when the user last logged in, or {@code null} if never
 */
public record User(long id, String username, Role role, boolean disabled, Instant createdAt, Instant lastLoginAt) {

    public boolean isAdmin() {
        return role == Role.ADMIN;
    }
}
