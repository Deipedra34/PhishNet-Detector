package com.phishnet.auth;

import com.phishnet.util.SecretFiles;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * The random key that session tokens are signed with, kept in a file of its own (not in the
 * database, which people copy and share) so sessions survive a restart. Deleting the file
 * logs everyone out.
 */
public final class SessionSecret {

    public static final String FILE_NAME = "session-secret";

    /** 256 bits, what HMAC-SHA-256 calls for. */
    static final int SECRET_BYTES = 32;

    private SessionSecret() {
    }

    /** Reads the secret from {@code file}, or saves a new random one there. */
    public static byte[] loadOrCreate(Path file) throws IOException {
        try {
            byte[] secret = Base64.getDecoder().decode(Files.readString(file, StandardCharsets.UTF_8).strip());
            if (secret.length < SECRET_BYTES) {
                throw new IOException("Session secret file " + file + " is too short; delete it to get a new one");
            }
            return secret;
        } catch (NoSuchFileException e) {
            byte[] secret = new byte[SECRET_BYTES];
            new SecureRandom().nextBytes(secret);
            SecretFiles.write(file, Base64.getEncoder().encodeToString(secret));
            return secret;
        } catch (IllegalArgumentException e) {
            throw new IOException("Session secret file " + file + " is damaged; delete it to get a new one", e);
        }
    }
}
