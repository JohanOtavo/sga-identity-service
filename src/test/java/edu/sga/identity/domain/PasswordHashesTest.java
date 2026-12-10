package edu.sga.identity.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class PasswordHashesTest {
    @Test
    void generatedSaltMatchesOnlyItsPassword() {
        String salt = PasswordHashes.newSalt();
        String hash = PasswordHashes.hash("correct horse battery staple", salt, PasswordHashes.CURRENT_ITERATIONS);

        assertHexLength(32, salt);
        assertHexLength(64, hash);
        assertTrue(PasswordHashes.matches("correct horse battery staple", salt, hash, PasswordHashes.CURRENT_ITERATIONS));
        assertFalse(PasswordHashes.matches("incorrect password", salt, hash, PasswordHashes.CURRENT_ITERATIONS));
        assertNotEquals(salt, PasswordHashes.newSalt());
    }

    @Test
    void absentAccountSaltDerivesAHashOfTheSameShape() {
        // El login deriva con este salt cuando el correo no tiene cuenta, para que un correo sin
        // registrar tarde lo mismo que uno registrado. Si el salt no fuera hexadecimal valido,
        // cada intento con un correo desconocido terminaria en error 500 en vez de 401.
        String hash = PasswordHashes.hash("cualquier contrasena", PasswordHashes.ABSENT_ACCOUNT_SALT, PasswordHashes.CURRENT_ITERATIONS);

        assertHexLength(32, PasswordHashes.ABSENT_ACCOUNT_SALT);
        assertHexLength(64, hash);
    }

    @Test
    void hashMatchesComparesAlreadyDerivedHashes() {
        String salt = PasswordHashes.newSalt();
        String stored = PasswordHashes.hash("clave institucional", salt, PasswordHashes.CURRENT_ITERATIONS);

        assertTrue(PasswordHashes.hashMatches(PasswordHashes.hash("clave institucional", salt, PasswordHashes.CURRENT_ITERATIONS), stored));
        assertFalse(PasswordHashes.hashMatches(PasswordHashes.hash("otra clave", salt, PasswordHashes.CURRENT_ITERATIONS), stored));
        assertFalse(PasswordHashes.hashMatches("", stored));
    }

    @Test
    void eachWorkFactorProducesItsOwnHash() {
        // Las cuentas creadas antes de la migracion V3 guardan 210.000 iteraciones. Deben poder
        // verificarse con su propio factor y nunca con el actual, porque si ambos coincidieran
        // el numero almacenado no estaria haciendo falta y la actualizacion seria incorrecta.
        String salt = PasswordHashes.newSalt();
        String legacy = PasswordHashes.hash("clave institucional", salt, PasswordHashes.LEGACY_ITERATIONS);

        assertTrue(PasswordHashes.matches("clave institucional", salt, legacy, PasswordHashes.LEGACY_ITERATIONS));
        assertFalse(PasswordHashes.matches("clave institucional", salt, legacy, PasswordHashes.CURRENT_ITERATIONS));
    }

    @Test
    void currentWorkFactorMeetsOwaspGuidance() {
        // OWASP pide al menos 600.000 iteraciones para PBKDF2 con HMAC-SHA-256.
        assertTrue(PasswordHashes.CURRENT_ITERATIONS >= 600_000,
                "El factor de trabajo quedo por debajo de lo que recomienda OWASP");
        assertTrue(PasswordHashes.LEGACY_ITERATIONS < PasswordHashes.CURRENT_ITERATIONS);
    }

    private static void assertHexLength(int length, String value) {
        assertEquals(length, value.length());
        assertTrue(value.matches("[0-9a-f]+"));
    }
}
