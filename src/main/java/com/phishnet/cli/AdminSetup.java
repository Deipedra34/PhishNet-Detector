package com.phishnet.cli;

import com.phishnet.auth.AccountException;
import com.phishnet.auth.AccountRules;
import com.phishnet.auth.AccountService;
import com.phishnet.auth.Role;
import com.phishnet.auth.User;
import com.phishnet.i18n.Messages;

import java.io.Console;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Map;

/**
 * Creates an admin account for {@code phishnet serve}. Like the mailbox password of
 * {@code phishnet monitor}, the password is never a command-line value: it comes from a
 * masked prompt or the {@value #PASSWORD_ENV} environment variable.
 */
final class AdminSetup {

    static final String USERNAME_ENV = "PHISHNET_ADMIN_USERNAME";
    static final String PASSWORD_ENV = "PHISHNET_ADMIN_PASSWORD";

    /** Left next to the database once someone has chosen to go without accounts. */
    static final String SKIPPED_FILE_NAME = "accounts-skipped";

    /** A terminal to ask questions in; both methods return null at end of input. */
    interface Terminal {
        String readLine(String prompt);

        char[] readPassword(String prompt);
    }

    /** The terminal this process runs in, or {@code null} when there is nobody to ask. */
    static Terminal console() {
        Console console = System.console();
        if (console == null || !console.isTerminal()) {
            return null;
        }
        return new Terminal() {
            @Override
            public String readLine(String prompt) {
                return console.readLine("%s", prompt);
            }

            @Override
            public char[] readPassword(String prompt) {
                return console.readPassword("%s", prompt);
            }
        };
    }

    private final AccountService accounts;
    private final PrintStream out;

    AdminSetup(AccountService accounts, PrintStream out) {
        this.accounts = accounts;
        this.out = out;
    }

    /**
     * Offers to create the first admin account. An empty username declines, which is
     * remembered in {@code skippedFile}, so the question is only asked once.
     *
     * @return the new admin, or {@code null} if declined
     */
    User offer(Terminal terminal, Path skippedFile) throws SQLException, IOException {
        if (Files.exists(skippedFile)) {
            return null;
        }
        out.println(Messages.text("accounts.setup.intro"));
        User admin = prompt(terminal);
        if (admin == null) {
            Path directory = skippedFile.toAbsolutePath().getParent();
            Files.createDirectories(directory);
            Files.writeString(skippedFile, "");
            out.println(Messages.text("accounts.setup.skipped"));
        }
        return admin;
    }

    /**
     * Creates the first admin from the environment, for servers without a terminal.
     *
     * @return the new admin, or {@code null} if the two variables aren't both set
     */
    User fromEnvironment(Map<String, String> environment) throws SQLException, AccountException {
        String username = environment.get(USERNAME_ENV);
        String password = environment.get(PASSWORD_ENV);
        if (username == null || username.isBlank() || password == null || password.isEmpty()) {
            return null;
        }
        return created(accounts.createUser(username.strip(), password, Role.ADMIN));
    }

    /**
     * Asks for a username and password (twice) until they make a valid account.
     *
     * @return the new admin, or {@code null} if the username was left empty or the input ended
     */
    User prompt(Terminal terminal) throws SQLException {
        while (true) {
            String username = terminal.readLine(Messages.text("accounts.setup.username") + " ");
            if (username == null || username.isBlank()) {
                return null;
            }
            try {
                AccountRules.checkUsername(username.strip());
                String password = promptPassword(terminal);
                if (password == null) {
                    return null;
                }
                return created(accounts.createUser(username.strip(), password, Role.ADMIN));
            } catch (AccountException e) {
                out.println(e.localized());
            }
        }
    }

    private String promptPassword(Terminal terminal) {
        while (true) {
            char[] first = terminal.readPassword(Messages.text("accounts.setup.password") + " ");
            if (first == null) {
                return null;
            }
            String password = new String(first);
            Arrays.fill(first, '\0');
            try {
                AccountRules.checkPassword(password);
            } catch (AccountException e) {
                out.println(e.localized());
                continue;
            }
            char[] second = terminal.readPassword(Messages.text("accounts.setup.repeat") + " ");
            if (second == null) {
                return null;
            }
            boolean same = Arrays.equals(password.toCharArray(), second);
            Arrays.fill(second, '\0');
            if (same) {
                return password;
            }
            out.println(Messages.text("accounts.setup.mismatch"));
        }
    }

    private User created(User admin) {
        out.println(Messages.text("accounts.setup.created", admin.username()));
        return admin;
    }
}
