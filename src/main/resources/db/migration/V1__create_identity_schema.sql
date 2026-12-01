CREATE TABLE account (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    person_id VARCHAR(100) NOT NULL UNIQUE,
    email VARCHAR(254) NOT NULL UNIQUE,
    password_hash CHAR(64) NOT NULL,
    password_salt CHAR(32) NOT NULL,
    role VARCHAR(15) NOT NULL CHECK (role IN ('ADMINISTRADOR', 'DOCENTE', 'ESTUDIANTE')),
    status VARCHAR(10) NOT NULL DEFAULT 'ACTIVO' CHECK (status IN ('ACTIVO', 'INACTIVO')),
    must_change_password BOOLEAN NOT NULL DEFAULT TRUE,
    last_access_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE account_session (
    token_hash CHAR(64) PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    csrf_hash CHAR(64) NOT NULL,
    csrf_token VARCHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX account_session_expiry_idx ON account_session(expires_at);

CREATE TABLE institution_branding (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    institution_name VARCHAR(100) NOT NULL,
    logo_url VARCHAR(500),
    primary_color CHAR(7) NOT NULL CHECK (primary_color ~ '^#[0-9A-Fa-f]{6}$'),
    accent_color CHAR(7) NOT NULL CHECK (accent_color ~ '^#[0-9A-Fa-f]{6}$'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO institution_branding(singleton, institution_name, logo_url, primary_color, accent_color)
VALUES (TRUE, 'SGA · Grupo 6', NULL, '#183153', '#25B8B0');
