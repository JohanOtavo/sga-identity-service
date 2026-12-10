package edu.sga.identity.domain;

import java.time.OffsetDateTime;
import java.util.Optional;

/** Acceso a sesiones abiertas y a los enlaces de restablecimiento. */
public interface SessionRepository {
    Optional<SessionContext> findByTokenHash(String tokenHash);

    void create(String tokenHash, long accountId, String csrfHash, String csrfToken, OffsetDateTime expiresAt);

    void renew(String tokenHash, OffsetDateTime expiresAt);

    void deleteByTokenHash(String tokenHash);

    void deleteAllOfAccount(long accountId);

    void deleteOtherSessionsOfAccount(long accountId, String keptTokenHash);

    void deleteSessionsOfInactiveAccountsOfPerson(String personId);
}
