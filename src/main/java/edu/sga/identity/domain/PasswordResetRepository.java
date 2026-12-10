package edu.sga.identity.domain;

import java.time.OffsetDateTime;
import java.util.Optional;

/** Acceso a los enlaces de restablecimiento. Solo se guarda el resumen del token (ADR-012). */
public interface PasswordResetRepository {
    int requestsSince(long accountId, int minutes);

    void create(String tokenHash, long accountId, OffsetDateTime expiresAt);

    /**
     * Cuenta a la que pertenece un enlace vigente y sin usar, bloqueando su fila. Dos peticiones
     * con el mismo token en paralelo quedan en orden: la segunda ve el enlace ya consumido.
     */
    Optional<Long> claimAccountOfUsableToken(String tokenHash);

    void markAllPendingAsUsed(long accountId);
}
