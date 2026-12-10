package edu.sga.identity.data;

import edu.sga.identity.domain.LoginAttemptRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Registro de intentos fallidos por correo. Se cuenta exista o no la cuenta, para que el bloqueo
 * no revele cuales correos estan registrados (RN-29).
 */
@Repository
public class JdbcLoginAttemptRepository implements LoginAttemptRepository {
    private static final int RETENTION_HOURS = 24;

    private final JdbcTemplate jdbc;

    public JdbcLoginAttemptRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public int failuresSince(String email, int minutes) {
        Integer recent = jdbc.queryForObject(
                "SELECT count(*) FROM login_attempt WHERE email=? AND created_at > now() - (? * interval '1 minute')",
                Integer.class, email, minutes);
        return recent == null ? 0 : recent;
    }

    /**
     * Se ejecuta en una transaccion propia porque quien llama rechaza el acceso lanzando una
     * excepcion: en la transaccion del login el registro se perderia al revertirse.
     */
    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordFailure(String email) {
        jdbc.update("INSERT INTO login_attempt(email) VALUES(?)", email);
        jdbc.update("DELETE FROM login_attempt WHERE created_at < now() - (? * interval '1 hour')", RETENTION_HOURS);
    }

    @Override
    public void clear(String email) {
        jdbc.update("DELETE FROM login_attempt WHERE email=?", email);
    }
}
