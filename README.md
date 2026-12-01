# sga-identity-service

Servicio independiente Spring Boot 4.2 / Java 25.

- API versionada bajo /v1 y base PostgreSQL de propiedad exclusiva del servicio.
- Migraciones Flyway en `src/main/resources/db/migration`.
- Health checks en /health/live y /health/ready.
- Inicio de sesión con cookie `HttpOnly`, token CSRF, vencimiento de sesión y cambio obligatorio de clave inicial.
- Administración de cuentas por rol/estado, protección para mantener al menos una cuenta administradora y marca institucional.
- Hash de contraseñas PBKDF2-HMAC-SHA256 y tokens de sesión almacenados como SHA-256.
- Cuenta administradora inicial configurable con `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD` y `BOOTSTRAP_ADMIN_PERSON_ID`.
- `POST /v1/identity/accounts` valida la persona activa con `PEOPLE_SERVICE_URL` y el token interno `SERVICE_API_TOKEN`.
- Arranque independiente: `docker build -t sga-identity-service:local .`.

## Endpoints principales

- `POST /v1/identity/sessions`, `GET /v1/identity/sessions/me`, `DELETE /v1/identity/sessions/current`.
- `GET /v1/identity/accounts`, `POST /v1/identity/accounts`, `GET /v1/identity/accounts/{id}`.
- `PATCH /v1/identity/accounts/{id}/role`, `PATCH /v1/identity/accounts/{id}/status`, `GET /v1/identity/roles`.
- `PATCH /v1/identity/me/password` y `GET/PATCH /v1/identity/branding`.

La configuración Compose publica la API a través del gateway. Las operaciones de escritura autenticadas requieren `X-CSRF-Token` y origen del mismo sitio.

