package edu.sga.identity.data;

import edu.sga.identity.domain.PasswordResetRepository;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/** Unica clase que conoce el esquema de password_reset_request. */
@Repository
public class JdbcPasswordResetRepository implements PasswordResetRepository {
    private final JdbcTemplate jdbc;

    public JdbcPasswordResetRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public int requestsSince(long accountId, int minutes) {
        Integer recent = jdbc.queryForObject("""
                SELECT count(*) FROM password_reset_request
                WHERE account_id=? AND created_at > now() - (? * interval '1 minute')
                """, Integer.class, accountId, minutes);
        return recent == null ? 0 : recent;
    }

    @Override
    public void create(String tokenHash, long accountId, OffsetDateTime expiresAt) {
        jdbc.update("INSERT INTO password_reset_request(token_hash,account_id,expires_at) VALUES(?,?,?)",
                tokenHash, accountId, expiresAt);
    }

    @Override
    public Optional<Long> claimAccountOfUsableToken(String tokenHash) {
        // FOR UPDATE OF r bloquea la fila del enlace: si llegan dos peticiones con el mismo token
        // a la vez, la segunda espera y encuentra used_at ya puesto.
        List<Map<String, Object>> found = jdbc.queryForList("""
                SELECT r.account_id FROM password_reset_request r JOIN account a ON a.id = r.account_id
                WHERE r.token_hash = ? AND r.used_at IS NULL AND r.expires_at > now() AND a.status = 'ACTIVO'
                FOR UPDATE OF r
                """, tokenHash);
        return found.isEmpty() ? Optional.empty()
                : Optional.of(((Number) found.getFirst().get("account_id")).longValue());
    }

    @Override
    public void markAllPendingAsUsed(long accountId) {
        jdbc.update("UPDATE password_reset_request SET used_at=now() WHERE account_id=? AND used_at IS NULL", accountId);
    }
}
