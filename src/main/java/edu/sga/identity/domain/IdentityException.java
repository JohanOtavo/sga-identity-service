package edu.sga.identity.domain;

/**
 * Error de una regla de negocio.
 *
 * <p>La capa de negocio no conoce HTTP, asi que no puede lanzar un error con su codigo de estado.
 * Nombra en su lugar la clase de fallo; la capa de presentacion la traduce. Gracias a eso una
 * prueba puede afirmar que una regla rechaza una entrada sin levantar un servidor (RNF-26).
 */
public final class IdentityException extends RuntimeException {
    public enum Kind { VALIDATION, UNAUTHENTICATED, FORBIDDEN, NOT_FOUND, CONFLICT, GONE, TOO_MANY_ATTEMPTS, UNAVAILABLE }

    private final transient Kind kind;
    private final String code;

    public IdentityException(Kind kind, String code, String message) {
        super(message);
        this.kind = kind;
        this.code = code;
    }

    public Kind kind() { return kind; }

    public String code() { return code; }
}
