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

    @Test
    void absentAccountSaltDerivesAHashOfTheSameShape() {
        // El login deriva con este salt cuando el correo no tiene cuenta, para que un correo sin
        // registrar tarde lo mismo que uno registrado. Si el salt no fuera hexadecimal valido,
        // cada intento con un correo desconocido terminaria en error 500 en vez de 401.
        String hash = PasswordHashes.hash("cualquier contrasena", PasswordHashes.ABSENT_ACCOUNT_SALT);

        assertHexLength(32, PasswordHashes.ABSENT_ACCOUNT_SALT);
        assertHexLength(64, hash);
    }

    @Test
    void hashMatchesComparesAlreadyDerivedHashes() {
        String salt = PasswordHashes.newSalt();
        String stored = PasswordHashes.hash("clave institucional", salt);

        assertTrue(PasswordHashes.hashMatches(PasswordHashes.hash("clave institucional", salt), stored));
        assertFalse(PasswordHashes.hashMatches(PasswordHashes.hash("otra clave", salt), stored));
        assertFalse(PasswordHashes.hashMatches("", stored));
    }

    private static void assertHexLength(int length, String value) {
        assertEquals(length, value.length());
        assertTrue(value.matches("[0-9a-f]+"));
    }
}
