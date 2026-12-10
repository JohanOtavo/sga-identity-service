package edu.sga.identity.domain;

import java.time.OffsetDateTime;

/** Cuenta de acceso, sin sus credenciales: lo que puede verse y listarse. */
public record Account(long id, String personId, String email, String role, String status,
        boolean mustChangePassword, OffsetDateTime lastAccessAt, OffsetDateTime createdAt) {

    public boolean active() { return "ACTIVO".equals(status); }

    public boolean administrator() { return "ADMINISTRADOR".equals(role); }
}
