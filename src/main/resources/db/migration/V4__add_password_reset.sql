-- ADR-012: restablecimiento de contrasena por autoservicio con enlace por correo.
-- Solo se guarda el resumen del token, nunca el token en claro: quien lea la tabla no puede
-- usar un enlace pendiente. La fila se conserva tras consumirse para que el mismo enlace no
-- sirva dos veces y para poder contar las solicitudes recientes (RN-30).
CREATE TABLE password_reset_request (
    token_hash CHAR(64) PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX password_reset_request_account_idx ON password_reset_request(account_id, created_at DESC);
