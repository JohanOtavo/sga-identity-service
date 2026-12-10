package edu.sga.identity.domain;

import java.util.regex.Pattern;

/** Limites de forma que comparten todos los caminos que aceptan credenciales o correos. */
public final class PasswordPolicy {
    public static final int MIN_LENGTH = 8;
    public static final int MAX_LENGTH = 128;
    public static final int MAX_EMAIL_LENGTH = 254;
    private static final Pattern EMAIL = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$");

    private PasswordPolicy() {}

    public static boolean validPassword(String password) {
        return password != null && password.length() >= MIN_LENGTH && password.length() <= MAX_LENGTH;
    }

    public static boolean validEmail(String email) {
        return email != null && !email.isEmpty() && email.length() <= MAX_EMAIL_LENGTH && EMAIL.matcher(email).matches();
    }

    /** Correo normalizado tal como se guarda y se busca: sin espacios y en minusculas. */
    public static String normalizeEmail(String email) {
        return email == null ? "" : email.trim().toLowerCase();
    }
}
