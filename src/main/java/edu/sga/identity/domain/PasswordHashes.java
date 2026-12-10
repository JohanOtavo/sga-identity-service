package edu.sga.identity.domain;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class PasswordHashes {
    /**
     * Factor de trabajo con el que se derivan las contrasenas nuevas. OWASP recomienda 600.000
     * iteraciones para PBKDF2 con HMAC-SHA-256:
     * https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
     *
     * <p>Cada cuenta guarda el factor con el que se derivo la suya, de modo que subir este numero
     * no invalida las contrasenas ya almacenadas: se vuelven a derivar al iniciar sesion.
     */
    public static final int CURRENT_ITERATIONS = 600_000;

    /** Factor con el que se derivaron las cuentas anteriores a la migracion V3. */
    public static final int LEGACY_ITERATIONS = 210_000;

    /** Salt de relleno para derivar una contrasena cuando el correo no tiene cuenta. */
    public static final String ABSENT_ACCOUNT_SALT = "00000000000000000000000000000000";

    private static final int BITS = 256;
    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordHashes() {}

    public static String newSalt() {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        return HexFormat.of().formatHex(salt);
    }

    public static String hash(String password, String saltHex, int iterations) {
        byte[] salt = HexFormat.of().parseHex(saltHex);
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, BITS);
        try {
            return HexFormat.of().formatHex(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded());
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Password hashing is unavailable", exception);
        } finally {
            spec.clearPassword();
        }
    }

    /** Compara en tiempo constante un resumen ya derivado contra el almacenado. */
    public static boolean hashMatches(String computedHex, String expectedHex) {
        return MessageDigest.isEqual(computedHex.getBytes(StandardCharsets.US_ASCII),
                expectedHex.getBytes(StandardCharsets.US_ASCII));
    }

    public static boolean matches(String candidate, String salt, String expectedHex, int iterations) {
        return hashMatches(hash(candidate, salt, iterations), expectedHex);
    }
}
