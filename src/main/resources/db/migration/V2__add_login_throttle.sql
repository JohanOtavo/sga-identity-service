-- Limita los intentos de inicio de sesion por correo. Se registra el intento fallido
-- aunque el correo no exista, para que el bloqueo no revele si hay una cuenta (RN-29).
CREATE TABLE login_attempt (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email VARCHAR(254) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX login_attempt_email_idx ON login_attempt(email, created_at DESC);
