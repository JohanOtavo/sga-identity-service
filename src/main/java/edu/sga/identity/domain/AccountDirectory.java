package edu.sga.identity.domain;

import edu.sga.identity.domain.IdentityException.Kind;
import java.util.List;
import org.springframework.stereotype.Service;

/** Reglas de administracion de cuentas: alta, consulta, cambio de rol y de estado. */
@Service
public class AccountDirectory {
    public static final int MAX_PAGE_SIZE = 100;
    public static final int DEFAULT_PAGE_SIZE = 20;

    private final AccountRepository accounts;
    private final SessionRepository sessions;
    private final PersonDirectory people;

    public AccountDirectory(AccountRepository accounts, SessionRepository sessions, PersonDirectory people) {
        this.accounts = accounts;
        this.sessions = sessions;
        this.people = people;
    }

    public AccountRepository.Page list(String email, String role, String status, Boolean mustChangePassword,
            int page, int pageSize) {
        // Un filtro que no reconocemos se ignora en vez de rechazarse: la pantalla puede enviar
        // cadenas vacias, y un listado vacio confundiria mas que mostrar todo.
        return accounts.listing(new AccountRepository.AccountFilter(email,
                Roles.valid(role) ? role : null,
                "ACTIVO".equals(status) || "INACTIVO".equals(status) ? status : null,
                mustChangePassword, Math.max(0, page),
                Math.min(MAX_PAGE_SIZE, Math.max(1, pageSize))));
    }

    public Account get(long accountId) {
        return accounts.findById(accountId)
                .orElseThrow(() -> new IdentityException(Kind.NOT_FOUND, "ACCOUNT_NOT_FOUND", "No se encontró la cuenta."));
    }

    public Account create(String personId, String rawEmail, String temporaryPassword, String role) {
        String email = PasswordPolicy.normalizeEmail(rawEmail);
        String person = personId == null ? "" : personId.trim();
        if (!person.matches("\\d+") || !PasswordPolicy.validEmail(email) || !Roles.valid(role)
                || !PasswordPolicy.validPassword(temporaryPassword)) {
            throw new IdentityException(Kind.VALIDATION, "VALIDATION_ERROR",
                    "Revisa persona, correo, rol y contraseña temporal.");
        }
        people.requireActive(person);
        return get(accounts.create(person, email, role, AuthenticationService.derive(temporaryPassword)));
    }

    public Account changeRole(long accountId, String role) {
        if (!Roles.valid(role)) {
            throw new IdentityException(Kind.VALIDATION, "VALIDATION_ERROR", "Selecciona un rol válido.");
        }
        accounts.lockAdministratorInvariant();
        Account existing = get(accountId);
        if (existing.administrator() && existing.active() && !Roles.ADMINISTRATOR.equals(role)) {
            requireAnotherAdministrator(accountId);
        }
        accounts.updateRole(accountId, role);
        return get(accountId);
    }

    public Account changeStatus(long accountId, String status) {
        if (!"ACTIVO".equals(status) && !"INACTIVO".equals(status)) {
            throw new IdentityException(Kind.VALIDATION, "VALIDATION_ERROR", "Selecciona un estado válido.");
        }
        accounts.lockAdministratorInvariant();
        Account existing = get(accountId);
        if (existing.administrator() && existing.active() && "INACTIVO".equals(status)) {
            requireAnotherAdministrator(accountId);
        }
        accounts.updateStatus(accountId, status);
        // Inactivar una cuenta no debe dejar sesiones vivas con las que seguir entrando.
        if ("INACTIVO".equals(status)) sessions.deleteAllOfAccount(accountId);
        return get(accountId);
    }

    /** Inactiva las cuentas de una persona que el servicio de personas acaba de dar de baja. */
    public int deactivatePerson(String personId) {
        List<Account> administrators = accounts.activeAdministratorsOfPerson(personId);
        if (!administrators.isEmpty()) {
            accounts.lockAdministratorInvariant();
            for (Account administrator : administrators) requireAnotherAdministrator(administrator.id());
        }
        int updated = accounts.deactivateAllOfPerson(personId);
        sessions.deleteSessionsOfInactiveAccountsOfPerson(personId);
        return updated;
    }

    /** RN: el sistema nunca puede quedarse sin una cuenta administradora activa. */
    private void requireAnotherAdministrator(long accountId) {
        if (accounts.countOtherActiveAdministrators(accountId) < 1) {
            throw new IdentityException(Kind.CONFLICT, "LAST_ADMINISTRATOR",
                    "Debe permanecer al menos una cuenta administradora activa.");
        }
    }
}
