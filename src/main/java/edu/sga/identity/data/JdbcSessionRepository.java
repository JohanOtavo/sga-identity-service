package edu.sga.identity.data;

import edu.sga.identity.domain.Account;
import edu.sga.identity.domain.SessionContext;
import edu.sga.identity.domain.SessionRepository;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/** Unica clase que conoce el esquema de account_session. */
@Repository
public class JdbcSessionRepository implements SessionRepository {
    private final JdbcTemplate jdbc;

    public JdbcSessionRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<SessionContext> findByTokenHash(String tokenHash) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT a.id AS account_id, a.person_id, a.email, a.role, a.status, a.must_change_password,
                    a.last_access_at, a.created_at, s.csrf_hash, s.csrf_token, s.expires_at
                FROM account_session s JOIN account a ON a.id=s.account_id
                WHERE s.token_hash=? AND s.expires_at>now() AND a.status='ACTIVO'
                """, tokenHash);
        if (rows.isEmpty()) return Optional.empty();
        Map<String, Object> row = rows.getFirst();
        Account account = new Account(((Number) row.get("account_id")).longValue(),
                String.valueOf(row.get("person_id")), (String) row.get("email"), (String) row.get("role"),
                (String) row.get("status"), Boolean.TRUE.equals(row.get("must_change_password")),
                instant(row.get("last_access_at")), instant(row.get("created_at")));
        return Optional.of(new SessionContext(tokenHash, account, (String) row.get("csrf_token"),
                (String) row.get("csrf_hash"), instant(row.get("expires_at"))));
    }

/**
     * El driver entrega las marcas timestamptz como {@link java.sql.Timestamp}. Se convierten a
     * UTC: el instante es el mismo y el texto resultante es ISO-8601, que el cliente sabe leer.
     */
    private static OffsetDateTime instant(Object value) {
        if (value == null) return null;
        if (value instanceof OffsetDateTime moment) return moment;
        if (value instanceof java.sql.Timestamp stamp) return stamp.toInstant().atOffset(java.time.ZoneOffset.UTC);
        throw new IllegalStateException("Tipo de marca de tiempo inesperado: " + value.getClass());
    }

    @Override
    public void create(String tokenHash, long accountId, String csrfHash, String csrfToken, OffsetDateTime expiresAt) {
        jdbc.update("INSERT INTO account_session(token_hash,account_id,csrf_hash,csrf_token,expires_at) VALUES(?,?,?,?,?)",
                tokenHash, accountId, csrfHash, csrfToken, expiresAt);
    }

    @Override
    public void renew(String tokenHash, OffsetDateTime expiresAt) {
        jdbc.update("UPDATE account_session SET expires_at=? WHERE token_hash=?", expiresAt, tokenHash);
    }

    @Override
    public void deleteByTokenHash(String tokenHash) {
        jdbc.update("DELETE FROM account_session WHERE token_hash=?", tokenHash);
    }

    @Override
    public void deleteAllOfAccount(long accountId) {
        jdbc.update("DELETE FROM account_session WHERE account_id=?", accountId);
    }

    @Override
    public void deleteOtherSessionsOfAccount(long accountId, String keptTokenHash) {
        jdbc.update("DELETE FROM account_session WHERE account_id=? AND token_hash<>?", accountId, keptTokenHash);
    }

    @Override
    public void deleteSessionsOfInactiveAccountsOfPerson(String personId) {
        jdbc.update("""
                DELETE FROM account_session
                WHERE account_id IN (SELECT id FROM account WHERE person_id=? AND status='INACTIVO')
                """, personId);
    }
}
