package edu.sga.identity.data;

import static org.assertj.core.api.Assertions.assertThat;

import edu.sga.identity.domain.Account;
import edu.sga.identity.domain.AccountRepository;
import edu.sga.identity.domain.Credential;
import edu.sga.identity.domain.SessionContext;
import java.time.OffsetDateTime;
import java.util.Optional;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Comprueba el SQL contra un PostgreSQL real con las migraciones aplicadas.
 *
 * <p>Las pruebas de reglas usan dobles en memoria; estas verifican lo que aquellas no pueden: que
 * las consultas existan, que el esquema las acepte y que las restricciones se cumplan.
 */
@Testcontainers
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class RepositoryIntegrationTest {
    @Container
    @SuppressWarnings("resource")
    private static final PostgreSQLContainer<?> POSTGRES =
            new PostgreSQLContainer<>("postgres:16-alpine").withDatabaseName("identity");

    private static JdbcTemplate jdbc;
    private JdbcAccountRepository accounts;
    private JdbcSessionRepository sessions;
    private JdbcPasswordResetRepository resets;
    private JdbcLoginAttemptRepository attempts;
    private int nextPerson;

    @BeforeAll
    static void migrate() {
        PGSimpleDataSource dataSource = new PGSimpleDataSource();
        dataSource.setUrl(POSTGRES.getJdbcUrl());
        dataSource.setUser(POSTGRES.getUsername());
        dataSource.setPassword(POSTGRES.getPassword());
        Flyway.configure().dataSource((DataSource) dataSource).load().migrate();
        jdbc = new JdbcTemplate(dataSource);
    }

    @BeforeEach
    void setUp() {
        accounts = new JdbcAccountRepository(jdbc);
        sessions = new JdbcSessionRepository(jdbc);
        resets = new JdbcPasswordResetRepository(jdbc);
        attempts = new JdbcLoginAttemptRepository(jdbc);
        jdbc.update("DELETE FROM password_reset_request");
        jdbc.update("DELETE FROM account_session");
        jdbc.update("DELETE FROM login_attempt");
        jdbc.update("DELETE FROM account");
        nextPerson = 4321;
    }

    /** El esquema admite una sola cuenta por persona, asi que cada una recibe la suya. */
    private Account givenAccount(String email, String role) {
        return givenAccount(Integer.toString(nextPerson++), email, role);
    }

    private Account givenAccount(String personId, String email, String role) {
        long id = accounts.create(personId, email, role, new Credential("abcdef", "hash-" + email, 600000));
        return accounts.findById(id).orElseThrow();
    }

    @Test
    @DisplayName("crea una cuenta y la encuentra por correo y por identificador")
    void create_yConsultas() {
        Account created = givenAccount("docente@sga.edu.co", "DOCENTE");

        assertThat(accounts.findByEmail("docente@sga.edu.co")).get()
                .extracting(Account::id).isEqualTo(created.id());
        assertThat(accounts.findById(created.id())).isPresent();
        assertThat(accounts.findByEmail("nadie@sga.edu.co")).isEmpty();
        assertThat(accounts.findById(999_999L)).isEmpty();
        // Toda cuenta nueva nace obligada a cambiar la contrasena temporal.
        assertThat(created.mustChangePassword()).isTrue();
        assertThat(created.active()).isTrue();
    }

    @Test
    @DisplayName("guarda y devuelve la credencial con su factor de trabajo")
    void credencial_seGuardaCompleta() {
        Account account = givenAccount("docente@sga.edu.co", "DOCENTE");

        Credential stored = accounts.credentialOf(account.id()).orElseThrow();

        assertThat(stored.iterations()).isEqualTo(600000);
        assertThat(stored.hash()).isEqualTo("hash-docente@sga.edu.co");
        assertThat(accounts.credentialOf(999_999L)).isEmpty();
    }

    @Test
    @DisplayName("reemplazar la credencial puede limpiar el cambio obligatorio")
    void replaceCredential_limpiaElCambioObligatorio() {
        Account account = givenAccount("docente@sga.edu.co", "DOCENTE");

        accounts.replaceCredential(account.id(), new Credential("ffffff", "nuevo-hash", 600000), true);

        assertThat(accounts.findById(account.id()).orElseThrow().mustChangePassword()).isFalse();
        assertThat(accounts.credentialOf(account.id()).orElseThrow().hash()).isEqualTo("nuevo-hash");
    }

    @Test
    @DisplayName("el listado filtra, pagina y cuenta el total")
    void listing_filtraYPagina() {
        givenAccount("a@sga.edu.co", "DOCENTE");
        givenAccount("b@sga.edu.co", "DOCENTE");
        givenAccount("c@sga.edu.co", "ADMINISTRADOR");

        AccountRepository.Page todos = accounts.listing(
                new AccountRepository.AccountFilter(null, null, null, null, 0, 20));
        AccountRepository.Page docentes = accounts.listing(
                new AccountRepository.AccountFilter(null, "DOCENTE", null, null, 0, 20));
        AccountRepository.Page primeraPagina = accounts.listing(
                new AccountRepository.AccountFilter(null, null, null, null, 0, 2));
        AccountRepository.Page porCorreo = accounts.listing(
                new AccountRepository.AccountFilter("b@", null, null, null, 0, 20));

        assertThat(todos.total()).isEqualTo(3);
        assertThat(docentes.items()).hasSize(2);
        assertThat(primeraPagina.items()).hasSize(2);
        assertThat(primeraPagina.total()).isEqualTo(3);
        assertThat(porCorreo.items()).singleElement().extracting(Account::email).isEqualTo("b@sga.edu.co");
    }

    @Test
    @DisplayName("cuenta los administradores activos distintos del indicado")
    void countOtherActiveAdministrators() {
        Account primero = givenAccount("admin1@sga.edu.co", "ADMINISTRADOR");
        Account segundo = givenAccount("admin2@sga.edu.co", "ADMINISTRADOR");

        assertThat(accounts.countOtherActiveAdministrators(primero.id())).isEqualTo(1);

        accounts.updateStatus(segundo.id(), "INACTIVO");

        assertThat(accounts.countOtherActiveAdministrators(primero.id())).isZero();
    }

    @Test
    @DisplayName("el cerrojo del invariante de administrador se puede pedir")
    void lockAdministratorInvariant_noFalla() {
        accounts.lockAdministratorInvariant();
        assertThat(accounts.countOtherActiveAdministrators(1L)).isZero();
    }

    @Test
    @DisplayName("inactiva todas las cuentas de una persona y lista sus administradores activos")
    void cuentasPorPersona() {
        givenAccount("7001", "admin@sga.edu.co", "ADMINISTRADOR");

        assertThat(accounts.activeAdministratorsOfPerson("7001")).hasSize(1);
        assertThat(accounts.deactivateAllOfPerson("7001")).isEqualTo(1);
        assertThat(accounts.activeAdministratorsOfPerson("7001")).isEmpty();
    }

    @Test
    @DisplayName("una sesion vigente se resuelve y una vencida no")
    void sesiones_vigenteYVencida() {
        Account account = givenAccount("docente@sga.edu.co", "DOCENTE");
        sessions.create("hash-vigente", account.id(), "csrf-hash", "csrf", OffsetDateTime.now().plusMinutes(30));
        sessions.create("hash-vencida", account.id(), "csrf-hash", "csrf", OffsetDateTime.now().minusMinutes(1));

        Optional<SessionContext> vigente = sessions.findByTokenHash("hash-vigente");

        assertThat(vigente).isPresent();
        assertThat(vigente.orElseThrow().account().email()).isEqualTo("docente@sga.edu.co");
        assertThat(sessions.findByTokenHash("hash-vencida")).isEmpty();
        assertThat(sessions.findByTokenHash("hash-inexistente")).isEmpty();
    }

    @Test
    @DisplayName("una cuenta inactiva deja de resolver su sesion aunque el token siga vigente")
    void sesiones_cuentaInactiva_noResuelve() {
        Account account = givenAccount("docente@sga.edu.co", "DOCENTE");
        sessions.create("hash-1", account.id(), "csrf-hash", "csrf", OffsetDateTime.now().plusMinutes(30));

        accounts.updateStatus(account.id(), "INACTIVO");

        assertThat(sessions.findByTokenHash("hash-1")).isEmpty();
    }

    @Test
    @DisplayName("renovar alarga el vencimiento y borrar quita la sesion")
    void sesiones_renovarYBorrar() {
        Account account = givenAccount("docente@sga.edu.co", "DOCENTE");
        sessions.create("hash-1", account.id(), "csrf-hash", "csrf", OffsetDateTime.now().plusMinutes(1));

        sessions.renew("hash-1", OffsetDateTime.now().plusMinutes(45));
        assertThat(sessions.findByTokenHash("hash-1").orElseThrow().expiresAt())
                .isAfter(OffsetDateTime.now().plusMinutes(30));

        sessions.deleteByTokenHash("hash-1");
        assertThat(sessions.findByTokenHash("hash-1")).isEmpty();
    }

    @Test
    @DisplayName("borrar las demas sesiones conserva la actual")
    void sesiones_borrarLasOtras() {
        Account account = givenAccount("docente@sga.edu.co", "DOCENTE");
        sessions.create("hash-actual", account.id(), "c", "c", OffsetDateTime.now().plusMinutes(30));
        sessions.create("hash-otra", account.id(), "c", "c", OffsetDateTime.now().plusMinutes(30));

        sessions.deleteOtherSessionsOfAccount(account.id(), "hash-actual");

        assertThat(sessions.findByTokenHash("hash-actual")).isPresent();
        assertThat(sessions.findByTokenHash("hash-otra")).isEmpty();
    }

    @Test
    @DisplayName("al inactivar la cuenta de una persona se borran sus sesiones")
    void sesiones_porPersonaInactiva() {
        Account account = givenAccount("7002", "docente@sga.edu.co", "DOCENTE");
        sessions.create("hash-1", account.id(), "c", "c", OffsetDateTime.now().plusMinutes(30));
        accounts.deactivateAllOfPerson("7002");

        sessions.deleteSessionsOfInactiveAccountsOfPerson("7002");

        assertThat(jdbc.queryForObject("SELECT count(*) FROM account_session", Integer.class)).isZero();
    }

    @Test
    @DisplayName("un enlace de restablecimiento solo puede consumirse una vez")
    void restablecimiento_unSoloUso() {
        Account account = givenAccount("docente@sga.edu.co", "DOCENTE");
        String tokenHash = "a".repeat(64);
        resets.create(tokenHash, account.id(), OffsetDateTime.now().plusMinutes(30));

        assertThat(resets.claimAccountOfUsableToken(tokenHash)).contains(account.id());

        resets.markAllPendingAsUsed(account.id());

        assertThat(resets.claimAccountOfUsableToken(tokenHash)).isEmpty();
    }

    @Test
    @DisplayName("un enlace vencido o de cuenta inactiva no se puede consumir")
    void restablecimiento_vencidoOCuentaInactiva() {
        Account account = givenAccount("docente@sga.edu.co", "DOCENTE");
        resets.create("b".repeat(64), account.id(), OffsetDateTime.now().minusMinutes(1));
        resets.create("c".repeat(64), account.id(), OffsetDateTime.now().plusMinutes(30));

        assertThat(resets.claimAccountOfUsableToken("b".repeat(64))).isEmpty();

        accounts.updateStatus(account.id(), "INACTIVO");

        assertThat(resets.claimAccountOfUsableToken("c".repeat(64))).isEmpty();
    }

    @Test
    @DisplayName("cuenta las solicitudes de restablecimiento dentro de la ventana")
    void restablecimiento_cuentaSolicitudes() {
        Account account = givenAccount("docente@sga.edu.co", "DOCENTE");
        resets.create("d".repeat(64), account.id(), OffsetDateTime.now().plusMinutes(30));
        resets.create("e".repeat(64), account.id(), OffsetDateTime.now().plusMinutes(30));

        assertThat(resets.requestsSince(account.id(), 60)).isEqualTo(2);
        assertThat(resets.requestsSince(999_999L, 60)).isZero();
    }

    @Test
    @DisplayName("los intentos fallidos se cuentan por correo y se pueden limpiar")
    void intentosFallidos() {
        attempts.recordFailure("docente@sga.edu.co");
        attempts.recordFailure("docente@sga.edu.co");
        attempts.recordFailure("otro@sga.edu.co");

        assertThat(attempts.failuresSince("docente@sga.edu.co", 15)).isEqualTo(2);
        assertThat(attempts.failuresSince("otro@sga.edu.co", 15)).isEqualTo(1);

        attempts.clear("docente@sga.edu.co");

        assertThat(attempts.failuresSince("docente@sga.edu.co", 15)).isZero();
        assertThat(attempts.failuresSince("otro@sga.edu.co", 15)).isEqualTo(1);
    }

    @Test
    @DisplayName("la marca institucional se lee y se actualiza")
    void marcaInstitucional() {
        JdbcBrandingRepository branding = new JdbcBrandingRepository(jdbc);

        branding.save(new edu.sga.identity.domain.BrandingSettings("Institución SGA", "/logo.svg", "#102030", "#405060"));
        var current = branding.current();

        assertThat(current.institutionName()).isEqualTo("Institución SGA");
        assertThat(current.logoUrl()).isEqualTo("/logo.svg");
        assertThat(current.primaryColor()).isEqualTo("#102030");
    }
}
