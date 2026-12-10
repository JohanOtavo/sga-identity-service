package edu.sga.identity;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Frena la adivinanza de contrasenas contando los intentos fallidos por correo.
 *
 * <p>El conteo se lleva por correo exista o no la cuenta: asi el bloqueo no revela si hay
 * una cuenta registrada con ese correo (RN-29).
 */
@Component
class LoginThrottle {
    static final int MAX_ATTEMPTS = 10;
    static final int WINDOW_MINUTES = 15;
    private static final int RETENTION_HOURS = 24;

    private final JdbcTemplate jdbc;

    LoginThrottle(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    boolean blocked(String email) {
        Integer recent = jdbc.queryForObject(
                "SELECT count(*) FROM login_attempt WHERE email=? AND created_at > now() - (? * interval '1 minute')",
                Integer.class, email, WINDOW_MINUTES);
        return recent != null && recent >= MAX_ATTEMPTS;
    }

    /**
     * Se ejecuta en una transaccion propia porque quien llama rechaza el acceso lanzando una
     * excepcion: en la transaccion del login el registro se perderia al revertirse.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    void recordFailure(String email) {
        jdbc.update("INSERT INTO login_attempt(email) VALUES(?)", email);
        jdbc.update("DELETE FROM login_attempt WHERE created_at < now() - (? * interval '1 hour')", RETENTION_HOURS);
    }

    void clear(String email) {
        jdbc.update("DELETE FROM login_attempt WHERE email=?", email);
    }
}
