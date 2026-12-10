package edu.sga.identity.domain;

import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/** Sesiones en memoria para las pruebas de reglas. */
public class InMemorySessionRepository implements SessionRepository {
    private final Map<String, SessionContext> sessions = new LinkedHashMap<>();
    private final Map<String, Long> owners = new LinkedHashMap<>();
    private final InMemoryAccountRepository accounts;

    public InMemorySessionRepository(InMemoryAccountRepository accounts) {
        this.accounts = accounts;
    }

    public int count() {
        return sessions.size();
    }

    public Optional<SessionContext> any() {
        return sessions.values().stream().findFirst();
    }

    @Override
    public Optional<SessionContext> findByTokenHash(String tokenHash) {
        SessionContext session = sessions.get(tokenHash);
        if (session == null || session.expiresAt().isBefore(OffsetDateTime.now())) return Optional.empty();
        // La consulta real exige que la cuenta siga activa; el doble mantiene esa condicion.
        return accounts.findById(session.account().id()).filter(Account::active)
                .map(account -> new SessionContext(session.tokenHash(), account, session.csrfToken(),
                        session.csrfHash(), session.expiresAt()));
    }

    @Override
    public void create(String tokenHash, long accountId, String csrfHash, String csrfToken, OffsetDateTime expiresAt) {
        Account account = accounts.findById(accountId).orElseThrow();
        sessions.put(tokenHash, new SessionContext(tokenHash, account, csrfToken, csrfHash, expiresAt));
        owners.put(tokenHash, accountId);
    }

    @Override
    public void renew(String tokenHash, OffsetDateTime expiresAt) {
        sessions.computeIfPresent(tokenHash, (hash, session) -> new SessionContext(hash, session.account(),
                session.csrfToken(), session.csrfHash(), expiresAt));
    }

    @Override
    public void deleteByTokenHash(String tokenHash) {
        sessions.remove(tokenHash);
        owners.remove(tokenHash);
    }

    @Override
    public void deleteAllOfAccount(long accountId) {
        owners.entrySet().removeIf(entry -> {
            if (entry.getValue() == accountId) { sessions.remove(entry.getKey()); return true; }
            return false;
        });
    }

    @Override
    public void deleteOtherSessionsOfAccount(long accountId, String keptTokenHash) {
        owners.entrySet().removeIf(entry -> {
            if (entry.getValue() == accountId && !entry.getKey().equals(keptTokenHash)) {
                sessions.remove(entry.getKey());
                return true;
            }
            return false;
        });
    }

    @Override
    public void deleteSessionsOfInactiveAccountsOfPerson(String personId) {
        owners.entrySet().removeIf(entry -> {
            boolean inactive = accounts.findById(entry.getValue())
                    .filter(account -> account.personId().equals(personId) && !account.active()).isPresent();
            if (inactive) sessions.remove(entry.getKey());
            return inactive;
        });
    }
}
