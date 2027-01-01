package com.phishnet.auth;

import java.util.regex.Pattern;

/** What usernames and passwords an account may have. */
public final class AccountRules {

    public static final int MIN_PASSWORD_LENGTH = 8;
    public static final int MAX_USERNAME_LENGTH = 64;

    private static final Pattern USERNAME = Pattern.compile("[A-Za-z0-9._@-]{1," + MAX_USERNAME_LENGTH + "}");

    private AccountRules() {
    }

    public static void checkPassword(String password) throws AccountException {
        if (password.codePointCount(0, password.length()) < MIN_PASSWORD_LENGTH) {
            throw new AccountException(AccountException.Kind.INVALID, "account.error.passwordShort",
                    MIN_PASSWORD_LENGTH);
        }
        if (PasswordHasher.isTooLong(password)) {
            throw new AccountException(AccountException.Kind.INVALID, "account.error.passwordLong",
                    PasswordHasher.MAX_PASSWORD_BYTES);
        }
    }

    public static void checkUsername(String username) throws AccountException {
        if (!USERNAME.matcher(username).matches()) {
            throw new AccountException(AccountException.Kind.INVALID, "account.error.username",
                    MAX_USERNAME_LENGTH);
        }
    }
}
