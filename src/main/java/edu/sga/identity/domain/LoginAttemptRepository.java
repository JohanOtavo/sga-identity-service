package edu.sga.identity.domain;

/** Registro de intentos fallidos de acceso, para frenar la fuerza bruta. */
public interface LoginAttemptRepository {
    int failuresSince(String email, int minutes);

    void recordFailure(String email);

    void clear(String email);
}
