package edu.sga.identity.domain;

import java.time.OffsetDateTime;

/** Sesion resuelta a partir de la cookie, con la cuenta a la que pertenece. */
public record SessionContext(String tokenHash, Account account, String csrfToken, String csrfHash,
        OffsetDateTime expiresAt) {}
