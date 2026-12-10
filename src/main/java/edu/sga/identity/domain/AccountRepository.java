package edu.sga.identity.domain;

import java.util.List;
import java.util.Optional;

/**
 * Acceso a cuentas. La capa de negocio declara lo que necesita; la de datos decide como
 * consultarlo. Una prueba sustituye esta interfaz por una lista en memoria y ejercita las reglas
 * sin base de datos.
 */
public interface AccountRepository {
    Optional<Account> findByEmail(String email);

    Optional<Account> findById(long accountId);

    Optional<Credential> credentialOf(long accountId);

    /** Cuentas que cumplen el filtro, ya paginadas, junto al total que lo cumple. */
    Page listing(AccountFilter filter);

    long create(String personId, String email, String role, Credential credential);

    void replaceCredential(long accountId, Credential credential, boolean clearMustChangePassword);

    void updateRole(long accountId, String role);

    void updateStatus(long accountId, String status);

    void touchLastAccess(long accountId);

    /** Cuentas administradoras activas distintas de la indicada. */
    int countOtherActiveAdministrators(long accountId);

    List<Account> activeAdministratorsOfPerson(String personId);

    int deactivateAllOfPerson(String personId);

    /**
     * Serializa los cambios que pueden dejar al sistema sin administrador. Dos peticiones que
     * degradan a la ultima cuenta administradora a la vez pasarian ambas la comprobacion si no
     * se ordenaran.
     */
    void lockAdministratorInvariant();

    record Page(List<Account> items, int total) {}

    record AccountFilter(String email, String role, String status, Boolean mustChangePassword, int page, int pageSize) {}
}
