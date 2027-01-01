package com.phishnet.auth;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Issuing and checking session JWTs, and the secret they are signed with. */
class SessionTokensTest {

    private static final Instant NOW = Instant.parse("2027-01-01T10:00:00Z");
    private static final User ALICE = new User(7, "alice", Role.ADMIN, false, NOW, null);

    @TempDir
    Path tempDir;

    private static byte[] secret(int fill) {
        byte[] secret = new byte[32];
        Arrays.fill(secret, (byte) fill);
        return secret;
    }

    private static SessionTokens tokens(int secret, Instant now) {
        return new SessionTokens(secret(secret), Clock.fixed(now, ZoneOffset.UTC));
    }

    private static String issue(SessionTokens.Kind kind) {
        return tokens(1, NOW).issue(kind, "session-1", ALICE, NOW.plusSeconds(900));
    }

    @Test
    void anIssuedTokenVerifies() {
        String token = issue(SessionTokens.Kind.ACCESS);

        SessionTokens.Verified verified = tokens(1, NOW.plusSeconds(899))
                .verify(SessionTokens.Kind.ACCESS, token).orElseThrow();
        assertEquals("session-1", verified.sessionId());
        assertEquals(NOW.plusSeconds(900), verified.expiresAt());

        String header = new String(Base64.getUrlDecoder().decode(token.split("\\.")[0]), StandardCharsets.UTF_8);
        assertTrue(header.contains("HS256"), header);
    }

    @Test
    void anExpiredTokenIsRefused() {
        assertEquals(Optional.empty(), tokens(1, NOW.plusSeconds(901))
                .verify(SessionTokens.Kind.ACCESS, issue(SessionTokens.Kind.ACCESS)));
    }

    @Test
    void oneKindIsNotAcceptedAsTheOther() {
        assertEquals(Optional.empty(),
                tokens(1, NOW).verify(SessionTokens.Kind.ACCESS, issue(SessionTokens.Kind.REFRESH)));
        assertEquals(Optional.empty(),
                tokens(1, NOW).verify(SessionTokens.Kind.REFRESH, issue(SessionTokens.Kind.ACCESS)));
    }

    @Test
    void forgedTokensAreRefused() {
        String token = issue(SessionTokens.Kind.ACCESS);
        assertEquals(Optional.empty(), tokens(2, NOW).verify(SessionTokens.Kind.ACCESS, token), "another secret");

        String[] parts = token.split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
        String changed = encode(payload.replace("session-1", "session-2"));
        String unsigned = encode("{\"alg\":\"none\"}") + "." + parts[1] + ".";
        for (String forged : new String[] {parts[0] + "." + changed + "." + parts[2], unsigned,
                parts[0] + "." + parts[1] + ".", "garbage", "", null}) {
            assertEquals(Optional.empty(), tokens(1, NOW).verify(SessionTokens.Kind.ACCESS, forged), forged);
        }
    }

    private static String encode(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void theSecretIsCreatedOnceForItsOwnerOnly() throws Exception {
        Path file = tempDir.resolve("new").resolve("session-secret");
        byte[] created = SessionSecret.loadOrCreate(file);

        assertEquals(32, created.length);
        assertArrayEquals(created, SessionSecret.loadOrCreate(file));
        assertFalse(Arrays.equals(created, SessionSecret.loadOrCreate(tempDir.resolve("other"))));
        if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        }
    }

    @Test
    void anUnusableSecretFileIsReported() throws Exception {
        Path file = tempDir.resolve("session-secret");
        for (String content : new String[] {"", "c2hvcnQ=", "not base64!"}) {
            Files.writeString(file, content);
            assertTrue(assertThrows(IOException.class, () -> SessionSecret.loadOrCreate(file))
                    .getMessage().contains("delete it to get a new one"));
        }
    }
}
