package com.phishnet.auth;

import org.mindrot.jbcrypt.BCrypt;

import java.nio.charset.StandardCharsets;

/** Hashes passwords with bcrypt, each with its own random salt. */
public final class PasswordHasher {

    /** bcrypt's work factor: 2^12 rounds, a fraction of a second per password. */
    public static final int DEFAULT_COST = 12;

    /** bcrypt only looks at this many bytes, so longer passwords are refused rather than cut. */
    public static final int MAX_PASSWORD_BYTES = 72;

    private final int cost;

    public PasswordHasher() {
        this(DEFAULT_COST);
    }

    /** Same, with another work factor (lets tests run fast). */
    public PasswordHasher(int cost) {
        this.cost = cost;
    }

    public String hash(String password) {
        if (isTooLong(password)) {
            throw new IllegalArgumentException("Password is longer than " + MAX_PASSWORD_BYTES + " bytes");
        }
        return BCrypt.hashpw(password, BCrypt.gensalt(cost));
    }

    /** Whether {@code password} is the one {@code hash} was made from. */
    public boolean matches(String password, String hash) {
        if (isTooLong(password)) {
            return false;
        }
        try {
            return BCrypt.checkpw(password, hash);
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            // A damaged hash in the database matches nothing.
            return false;
        }
    }

    static boolean isTooLong(String password) {
        return password.getBytes(StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES;
    }
}
