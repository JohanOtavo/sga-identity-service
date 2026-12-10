package edu.sga.identity.domain;

import static org.assertj.core.api.Assertions.assertThat;

import edu.sga.identity.domain.IdentityException.Kind;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Reglas de administracion de cuentas, sin HTTP ni base de datos (RNF-26). */
class AccountDirectoryTest {
    private static final String PASSWORD = "temporal-123";

    private InMemoryAccountRepository accounts;
    private InMemorySessionRepository sessions;
    private StubPersonDirectory people;
    private AccountDirectory directory;

    @BeforeEach
    void setUp() {
        accounts = new InMemoryAccountRepository();
        sessions = new InMemorySessionRepository(accounts);
        people = new StubPersonDirectory();
        directory = new AccountDirectory(accounts, sessions, people);
    }

    private Account givenAdministrator(String email) {
        return accounts.given(email, Roles.ADMINISTRATOR, "ACTIVO", AuthenticationService.derive(PASSWORD), false);
    }

    @Test
    @DisplayName("crea la cuenta cuando la persona esta activa")
    void create_personaActiva_creaCuenta() {
        people.activePeople.add("4321");

        Account created = directory.create("4321", "Nuevo@SGA.edu.co", PASSWORD, "DOCENTE");

        assertThat(created.email()).isEqualTo("nuevo@sga.edu.co");
        assertThat(created.role()).isEqualTo("DOCENTE");
        assertThat(created.mustChangePassword()).isTrue();
    }

    @Test
    @DisplayName("no crea cuenta sobre una persona que no existe o esta inactiva")
    void create_personaDesconocida_rechaza() {
        assertThat(capture(() -> directory.create("9999", "x@sga.edu.co", PASSWORD, "DOCENTE")).code())
                .isEqualTo("PERSON_NOT_FOUND");
    }

    @Test
    @DisplayName("rechaza persona, correo, rol o contrasena invalidos antes de consultar personas")
    void create_entradasInvalidas_rechaza() {
        assertThat(capture(() -> directory.create("abc", "x@sga.edu.co", PASSWORD, "DOCENTE")).code())
                .isEqualTo("VALIDATION_ERROR");
        assertThat(capture(() -> directory.create("1", "sin-arroba", PASSWORD, "DOCENTE")).code())
                .isEqualTo("VALIDATION_ERROR");
        assertThat(capture(() -> directory.create("1", "x@sga.edu.co", PASSWORD, "RECTOR")).code())
                .isEqualTo("VALIDATION_ERROR");
        assertThat(capture(() -> directory.create("1", "x@sga.edu.co", "corta", "DOCENTE")).code())
                .isEqualTo("VALIDATION_ERROR");
    }

    @Test
    @DisplayName("no deja degradar a la ultima cuenta administradora activa")
    void changeRole_ultimoAdministrador_rechaza() {
        Account solo = givenAdministrator("admin@sga.edu.co");

        IdentityException error = capture(() -> directory.changeRole(solo.id(), "DOCENTE"));

        assertThat(error.code()).isEqualTo("LAST_ADMINISTRATOR");
        assertThat(error.kind()).isEqualTo(Kind.CONFLICT);
        assertThat(accounts.findById(solo.id()).orElseThrow().role()).isEqualTo(Roles.ADMINISTRATOR);
        // La comprobacion se hace bajo cerrojo: dos peticiones simultaneas no pueden colarse ambas.
        assertThat(accounts.administratorLocks).isEqualTo(1);
    }

    @Test
    @DisplayName("deja degradar a un administrador cuando queda otro activo")
    void changeRole_quedaOtroAdministrador_permite() {
        Account primero = givenAdministrator("admin1@sga.edu.co");
        givenAdministrator("admin2@sga.edu.co");

        Account updated = directory.changeRole(primero.id(), "DOCENTE");

        assertThat(updated.role()).isEqualTo("DOCENTE");
    }

    @Test
    @DisplayName("no deja inactivar a la ultima cuenta administradora activa")
    void changeStatus_ultimoAdministrador_rechaza() {
        Account solo = givenAdministrator("admin@sga.edu.co");

        assertThat(capture(() -> directory.changeStatus(solo.id(), "INACTIVO")).code())
                .isEqualTo("LAST_ADMINISTRATOR");
        assertThat(accounts.findById(solo.id()).orElseThrow().active()).isTrue();
    }

    @Test
    @DisplayName("inactivar una cuenta cierra sus sesiones abiertas")
    void changeStatus_inactivo_cierraSesiones() {
        givenAdministrator("admin@sga.edu.co");
        Account docente = accounts.given("doc@sga.edu.co", "DOCENTE", "ACTIVO", AuthenticationService.derive(PASSWORD), false);
        sessions.create("hash-1", docente.id(), "csrf-hash", "csrf", java.time.OffsetDateTime.now().plusMinutes(30));
        assertThat(sessions.count()).isEqualTo(1);

        directory.changeStatus(docente.id(), "INACTIVO");

        assertThat(sessions.count()).isZero();
    }

    @Test
    @DisplayName("rechaza roles y estados que no existen")
    void cambios_valoresInvalidos_rechaza() {
        Account cuenta = givenAdministrator("admin@sga.edu.co");

        assertThat(capture(() -> directory.changeRole(cuenta.id(), "RECTOR")).code()).isEqualTo("VALIDATION_ERROR");
        assertThat(capture(() -> directory.changeStatus(cuenta.id(), "SUSPENDIDO")).code()).isEqualTo("VALIDATION_ERROR");
    }

    @Test
    @DisplayName("una cuenta que no existe produce NOT_FOUND")
    void get_cuentaInexistente_noEncontrada() {
        IdentityException error = capture(() -> directory.get(404L));

        assertThat(error.code()).isEqualTo("ACCOUNT_NOT_FOUND");
        assertThat(error.kind()).isEqualTo(Kind.NOT_FOUND);
    }

    @Test
    @DisplayName("el tamano de pagina se acota entre 1 y el maximo")
    void list_tamanoDePagina_seAcota() {
        for (int index = 0; index < 5; index++) {
            accounts.given("cuenta" + index + "@sga.edu.co", "DOCENTE", "ACTIVO",
                    new Credential("salt", "hash", PasswordHashes.CURRENT_ITERATIONS), false);
        }

        assertThat(directory.list(null, null, null, null, 0, 2).items()).hasSize(2);
        assertThat(directory.list(null, null, null, null, 0, 0).items()).hasSize(1);
        assertThat(directory.list(null, null, null, null, -3, 999).items()).hasSize(5);
        assertThat(directory.list(null, null, null, null, 0, 2).total()).isEqualTo(5);
    }

    @Test
    @DisplayName("un filtro de rol o estado desconocido se ignora en vez de vaciar el listado")
    void list_filtroDesconocido_seIgnora() {
        accounts.given("doc@sga.edu.co", "DOCENTE", "ACTIVO",
                new Credential("salt", "hash", PasswordHashes.CURRENT_ITERATIONS), false);

        assertThat(directory.list(null, "RECTOR", null, null, 0, 20).items()).hasSize(1);
        assertThat(directory.list(null, null, "SUSPENDIDO", null, 0, 20).items()).hasSize(1);
        assertThat(directory.list(null, "DOCENTE", null, null, 0, 20).items()).hasSize(1);
        assertThat(directory.list(null, Roles.ADMINISTRATOR, null, null, 0, 20).items()).isEmpty();
    }

    @Test
    @DisplayName("dar de baja una persona inactiva sus cuentas y cierra sus sesiones")
    void deactivatePerson_inactivaCuentasYSesiones() {
        givenAdministrator("admin@sga.edu.co");
        Account docente = accounts.given("doc@sga.edu.co", "DOCENTE", "ACTIVO",
                new Credential("salt", "hash", PasswordHashes.CURRENT_ITERATIONS), false);
        sessions.create("hash-1", docente.id(), "csrf-hash", "csrf", java.time.OffsetDateTime.now().plusMinutes(30));

        int updated = directory.deactivatePerson(docente.personId());

        assertThat(updated).isEqualTo(1);
        assertThat(accounts.findById(docente.id()).orElseThrow().active()).isFalse();
        assertThat(sessions.count()).isZero();
    }

    @Test
    @DisplayName("dar de baja a la persona del ultimo administrador se rechaza")
    void deactivatePerson_ultimoAdministrador_rechaza() {
        Account solo = givenAdministrator("admin@sga.edu.co");

        assertThat(capture(() -> directory.deactivatePerson(solo.personId())).code()).isEqualTo("LAST_ADMINISTRATOR");
        assertThat(accounts.findById(solo.id()).orElseThrow().active()).isTrue();
    }

    private static IdentityException capture(Runnable action) {
        try {
            action.run();
        } catch (IdentityException exception) {
            return exception;
        }
        throw new AssertionError("Se esperaba un IdentityException y no se lanzo ninguno.");
    }
}
