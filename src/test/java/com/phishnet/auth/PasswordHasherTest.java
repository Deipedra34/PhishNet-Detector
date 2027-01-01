package com.phishnet.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Password hashing, and the rules for usernames and passwords. */
class PasswordHasherTest {

    private final PasswordHasher hasher = new PasswordHasher(4);

    @Test
    void hashesAreBcryptSaltedAndNeverThePassword() {
        String first = hasher.hash("correct horse battery");
        String second = hasher.hash("correct horse battery");

        assertTrue(first.startsWith("$2a$04$"), first);
        assertFalse(first.contains("correct"));
        assertNotEquals(first, second, "each hash has its own salt");
        assertTrue(hasher.matches("correct horse battery", first));
        assertTrue(hasher.matches("correct horse battery", second));
        assertFalse(hasher.matches("Correct horse battery", first));
        assertFalse(hasher.matches("", first));
    }

    @Test
    void theDefaultCostIsTwelve() {
        assertTrue(new PasswordHasher().hash("correct horse battery").startsWith("$2a$12$"));
    }

    @Test
    void passwordsBcryptWouldCutShortAreRefused() {
        String longest = "x".repeat(72);
        assertTrue(hasher.matches(longest, hasher.hash(longest)));
        assertFalse(hasher.matches(longest + "y", hasher.hash(longest)));
        assertThrows(IllegalArgumentException.class, () -> hasher.hash(longest + "y"));
    }

    @Test
    void aDamagedHashMatchesNothing() {
        assertFalse(hasher.matches("anything at all", "not a bcrypt hash"));
        assertFalse(hasher.matches("anything at all", ""));
    }

    @Test
    void passwordRules() {
        assertDoesNotThrow(() -> AccountRules.checkPassword("12345678"));
        assertDoesNotThrow(() -> AccountRules.checkPassword("x".repeat(72)));
        assertEquals("The password must have at least 8 characters",
                assertThrows(AccountException.class, () -> AccountRules.checkPassword("1234567")).getMessage());
        // 40 two-byte characters are 80 bytes.
        assertEquals("The password is too long (max 72 bytes)",
                assertThrows(AccountException.class, () -> AccountRules.checkPassword("ş".repeat(40))).getMessage());
    }

    @Test
    void usernameRules() {
        for (String valid : new String[] {"a", "alice", "alice.b_c-d@example.com", "x".repeat(64)}) {
            assertDoesNotThrow(() -> AccountRules.checkUsername(valid), valid);
        }
        for (String invalid : new String[] {"", "two words", "<script>", "ayşe", "x".repeat(65), "a\n"}) {
            AccountException e = assertThrows(AccountException.class, () -> AccountRules.checkUsername(invalid));
            assertEquals(AccountException.Kind.INVALID, e.kind());
        }
    }
}
