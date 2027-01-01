package com.phishnet.auth;

import java.util.Locale;

/** What a user account may do. */
public enum Role {
    /** Everything a {@link #USER} can, and managing the accounts themselves. */
    ADMIN,
    /** Scan, and read the history, statistics, and feed status. */
    USER;

    /** The name used in the database and the API: {@code admin} or {@code user}. */
    public String id() {
        return name().toLowerCase(Locale.ROOT);
    }

    /** The role called {@code id}, or {@code null} if there is none. */
    public static Role fromId(String id) {
        for (Role role : values()) {
            if (role.id().equals(id)) {
                return role;
            }
        }
        return null;
    }
}
