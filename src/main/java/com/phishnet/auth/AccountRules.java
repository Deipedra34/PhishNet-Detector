package com.phishnet.auth;

/** What passwords an account may have. */
public final class AccountRules {

    public static final int MIN_PASSWORD_LENGTH = 8;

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
}
