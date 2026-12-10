package edu.sga.identity.data;

import edu.sga.identity.domain.Account;
import edu.sga.identity.domain.AccountRepository;
import edu.sga.identity.domain.Credential;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/** Unica clase que conoce el esquema de la tabla account. */
@Repository
public class JdbcAccountRepository implements AccountRepository {
    /**
     * Clave del cerrojo que ordena los cambios sobre el ultimo administrador. Es arbitraria pero
     * fija: todas las transacciones que tocan esa invariante deben pedir la misma.
     */
    private static final long ADMINISTRATOR_LOCK = 881223L;

    private final JdbcTemplate jdbc;

    public JdbcAccountRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<Account> findByEmail(String email) {
        return single("SELECT * FROM account WHERE email=?", email);
    }

    @Override
    public Optional<Account> findById(long accountId) {
        return single("SELECT * FROM account WHERE id=?", accountId);
    }

    @Override
    public Optional<Credential> credentialOf(long accountId) {
        try {
            return Optional.of(toCredential(jdbc.queryForMap(
                    "SELECT password_hash, password_salt, password_iterations FROM account WHERE id=?", accountId)));
        } catch (EmptyResultDataAccessException absent) {
            return Optional.empty();
        }
    }

    @Override
    public Page listing(AccountFilter filter) {
        StringBuilder where = new StringBuilder(" WHERE TRUE");
        List<Object> values = new ArrayList<>();
        if (filter.email() != null && !filter.email().isBlank()) {
            where.append(" AND email ILIKE ?");
            values.add("%" + filter.email().trim().toLowerCase() + "%");
        }
        if (filter.role() != null) {
            where.append(" AND role=?");
            values.add(filter.role());
        }
        if (filter.status() != null) {
            where.append(" AND status=?");
            values.add(filter.status());
        }
        if (filter.mustChangePassword() != null) {
            where.append(" AND must_change_password=?");
            values.add(filter.mustChangePassword());
        }
        Integer total = jdbc.queryForObject("SELECT count(*) FROM account" + where, Integer.class, values.toArray());
        List<Object> paged = new ArrayList<>(values);
        paged.add(filter.pageSize());
        paged.add((long) filter.page() * filter.pageSize());
        List<Account> items = jdbc
                .queryForList("SELECT * FROM account" + where + " ORDER BY created_at DESC LIMIT ? OFFSET ?", paged.toArray())
                .stream().map(JdbcAccountRepository::toAccount).toList();
        return new Page(items, total == null ? 0 : total);
    }

    @Override
    public long create(String personId, String email, String role, Credential credential) {
        Long id = jdbc.queryForObject("""
                INSERT INTO account(person_id,email,password_hash,password_salt,password_iterations,role,status,must_change_password)
                VALUES(?,?,?,?,?,?,'ACTIVO',TRUE) RETURNING id
                """, Long.class, personId, email, credential.hash(), credential.salt(), credential.iterations(), role);
        if (id == null) throw new IllegalStateException("La insercion de la cuenta no devolvio identificador.");
        return id;
    }

    @Override
    public void replaceCredential(long accountId, Credential credential, boolean clearMustChangePassword) {
        String sql = clearMustChangePassword
                ? "UPDATE account SET password_hash=?,password_salt=?,password_iterations=?,must_change_password=FALSE WHERE id=?"
                : "UPDATE account SET password_hash=?,password_salt=?,password_iterations=? WHERE id=?";
        jdbc.update(sql, credential.hash(), credential.salt(), credential.iterations(), accountId);
    }

    @Override
    public void updateRole(long accountId, String role) {
        jdbc.update("UPDATE account SET role=? WHERE id=?", role, accountId);
    }

    @Override
    public void updateStatus(long accountId, String status) {
        jdbc.update("UPDATE account SET status=? WHERE id=?", status, accountId);
    }

    @Override
    public void touchLastAccess(long accountId) {
        jdbc.update("UPDATE account SET last_access_at=now() WHERE id=?", accountId);
    }

    @Override
    public int countOtherActiveAdministrators(long accountId) {
        Integer count = jdbc.queryForObject(
                "SELECT count(*) FROM account WHERE role='ADMINISTRADOR' AND status='ACTIVO' AND id<>?", Integer.class, accountId);
        return count == null ? 0 : count;
    }

    @Override
    public List<Account> activeAdministratorsOfPerson(String personId) {
        return jdbc.queryForList("SELECT * FROM account WHERE person_id=? AND role='ADMINISTRADOR' AND status='ACTIVO'", personId)
                .stream().map(JdbcAccountRepository::toAccount).toList();
    }

    @Override
    public int deactivateAllOfPerson(String personId) {
        return jdbc.update("UPDATE account SET status='INACTIVO' WHERE person_id=?", personId);
    }

    @Override
    public void lockAdministratorInvariant() {
        jdbc.queryForList("SELECT pg_advisory_xact_lock(?)", ADMINISTRATOR_LOCK);
    }

    private Optional<Account> single(String sql, Object argument) {
        List<Map<String, Object>> rows = jdbc.queryForList(sql, argument);
        return rows.isEmpty() ? Optional.empty() : Optional.of(toAccount(rows.getFirst()));
    }

    private static Account toAccount(Map<String, Object> row) {
        return new Account(((Number) row.get("id")).longValue(), String.valueOf(row.get("person_id")),
                (String) row.get("email"), (String) row.get("role"), (String) row.get("status"),
                Boolean.TRUE.equals(row.get("must_change_password")),
                instant(row.get("last_access_at")), instant(row.get("created_at")));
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

    private static Credential toCredential(Map<String, Object> row) {
        return new Credential(String.valueOf(row.get("password_salt")).trim(),
                String.valueOf(row.get("password_hash")).trim(),
                ((Number) row.get("password_iterations")).intValue());
    }
}
