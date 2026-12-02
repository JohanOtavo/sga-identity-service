package edu.sga.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class PasswordHashesTest {
    @Test
    void generatedSaltMatchesOnlyItsPassword() {
        String salt = PasswordHashes.newSalt();
        String hash = PasswordHashes.hash("correct horse battery staple", salt);

        assertHexLength(32, salt);
        assertHexLength(64, hash);
        assertTrue(PasswordHashes.matches("correct horse battery staple", salt, hash));
        assertFalse(PasswordHashes.matches("incorrect password", salt, hash));
        assertNotEquals(salt, PasswordHashes.newSalt());
    }

    private static void assertHexLength(int length, String value) {
        assertEquals(length, value.length());
        assertTrue(value.matches("[0-9a-f]+"));
    }
}
