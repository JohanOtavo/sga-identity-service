package edu.sga.identity.domain;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Cuentas en memoria para las pruebas de reglas.
 *
 * <p>Sustituye a la base de datos sin cambiar el contrato: por eso las reglas de negocio pueden
 * ejercitarse sin levantar PostgreSQL ni un servidor HTTP (RNF-26).
 */
public class InMemoryAccountRepository implements AccountRepository {
    private final Map<Long, Account> accounts = new LinkedHashMap<>();
    private final Map<Long, Credential> credentials = new LinkedHashMap<>();
    private final AtomicLong sequence = new AtomicLong();

    /** Veces que se pidio el cerrojo del invariante de administrador. */
    public int administratorLocks;

    /** Da de alta una cuenta ya existente, para preparar el escenario de una prueba. */
    public Account given(String email, String role, String status, Credential credential, boolean mustChangePassword) {
        long id = sequence.incrementAndGet();
        Account account = new Account(id, "100" + id, email, role, status, mustChangePassword,
                null, OffsetDateTime.now().minusDays(id));
        accounts.put(id, account);
        credentials.put(id, credential);
        return account;
    }

    @Override
    public Optional<Account> findByEmail(String email) {
        return accounts.values().stream().filter(account -> account.email().equals(email)).findFirst();
    }

    @Override
    public Optional<Account> findById(long accountId) {
        return Optional.ofNullable(accounts.get(accountId));
    }

    @Override
    public Optional<Credential> credentialOf(long accountId) {
        return Optional.ofNullable(credentials.get(accountId));
    }

    @Override
    public Page listing(AccountFilter filter) {
        List<Account> matching = accounts.values().stream()
                .filter(account -> filter.email() == null || filter.email().isBlank()
                        || account.email().contains(filter.email().trim().toLowerCase()))
                .filter(account -> filter.role() == null || filter.role().equals(account.role()))
                .filter(account -> filter.status() == null || filter.status().equals(account.status()))
                .filter(account -> filter.mustChangePassword() == null
                        || filter.mustChangePassword() == account.mustChangePassword())
                .sorted(Comparator.comparing(Account::createdAt).reversed())
                .toList();
        int from = Math.min(filter.page() * filter.pageSize(), matching.size());
        int to = Math.min(from + filter.pageSize(), matching.size());
        return new Page(new ArrayList<>(matching.subList(from, to)), matching.size());
    }

    @Override
    public long create(String personId, String email, String role, Credential credential) {
        long id = sequence.incrementAndGet();
        accounts.put(id, new Account(id, personId, email, role, "ACTIVO", true, null, OffsetDateTime.now()));
        credentials.put(id, credential);
        return id;
    }

    @Override
    public void replaceCredential(long accountId, Credential credential, boolean clearMustChangePassword) {
        credentials.put(accountId, credential);
        if (clearMustChangePassword) {
            accounts.computeIfPresent(accountId, (id, account) -> new Account(account.id(), account.personId(),
                    account.email(), account.role(), account.status(), false, account.lastAccessAt(), account.createdAt()));
        }
    }

    @Override
    public void updateRole(long accountId, String role) {
        accounts.computeIfPresent(accountId, (id, account) -> new Account(account.id(), account.personId(),
                account.email(), role, account.status(), account.mustChangePassword(),
                account.lastAccessAt(), account.createdAt()));
    }

    @Override
    public void updateStatus(long accountId, String status) {
        accounts.computeIfPresent(accountId, (id, account) -> new Account(account.id(), account.personId(),
                account.email(), account.role(), status, account.mustChangePassword(),
                account.lastAccessAt(), account.createdAt()));
    }

    @Override
    public void touchLastAccess(long accountId) {
        accounts.computeIfPresent(accountId, (id, account) -> new Account(account.id(), account.personId(),
                account.email(), account.role(), account.status(), account.mustChangePassword(),
                OffsetDateTime.now(), account.createdAt()));
    }

    @Override
    public int countOtherActiveAdministrators(long accountId) {
        return (int) accounts.values().stream()
                .filter(account -> account.id() != accountId && account.administrator() && account.active()).count();
    }

    @Override
    public List<Account> activeAdministratorsOfPerson(String personId) {
        return accounts.values().stream()
                .filter(account -> account.personId().equals(personId) && account.administrator() && account.active())
                .toList();
    }

    @Override
    public int deactivateAllOfPerson(String personId) {
        List<Account> affected = accounts.values().stream()
                .filter(account -> account.personId().equals(personId)).toList();
        affected.forEach(account -> updateStatus(account.id(), "INACTIVO"));
        return affected.size();
    }

    @Override
    public void lockAdministratorInvariant() {
        administratorLocks++;
    }
}
