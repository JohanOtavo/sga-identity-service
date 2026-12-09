package edu.sga.identity;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

final class PasswordHashes {
    /** Salt de relleno para derivar una contrasena cuando el correo no tiene cuenta. */
    static final String ABSENT_ACCOUNT_SALT = "00000000000000000000000000000000";

    private static final int ITERATIONS = 210_000;
    private static final int BITS = 256;
    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordHashes() {}

    static String newSalt() {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        return HexFormat.of().formatHex(salt);
    }

    static String hash(String password, String saltHex) {
        byte[] salt = HexFormat.of().parseHex(saltHex);
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, BITS);
        try {
            return HexFormat.of().formatHex(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded());
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Password hashing is unavailable", exception);
        } finally {
            spec.clearPassword();
        }
    }

    /** Compara en tiempo constante un resumen ya derivado contra el almacenado. */
    static boolean hashMatches(String computedHex, String expectedHex) {
        return MessageDigest.isEqual(computedHex.getBytes(StandardCharsets.US_ASCII),
                expectedHex.getBytes(StandardCharsets.US_ASCII));
    }

    static boolean matches(String candidate, String salt, String expectedHex) {
        return MessageDigest.isEqual(HexFormat.of().parseHex(hash(candidate, salt)), HexFormat.of().parseHex(expectedHex));
    }
}
