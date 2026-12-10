package edu.sga.identity.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import edu.sga.identity.domain.IdentityException.Kind;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Reglas de acceso ejercitadas sin HTTP ni base de datos (RNF-26). */
class AuthenticationServiceTest {
    private static final String EMAIL = "docente@sga.edu.co";
    private static final String PASSWORD = "clave-correcta-1";

    private InMemoryAccountRepository accounts;
    private InMemorySessionRepository sessions;
    private InMemoryLoginAttemptRepository attempts;
    private AuthenticationService authentication;

    @BeforeEach
    void setUp() {
        accounts = new InMemoryAccountRepository();
        sessions = new InMemorySessionRepository(accounts);
        attempts = new InMemoryLoginAttemptRepository();
        authentication = new AuthenticationService(accounts, sessions, attempts);
    }

    private Account givenActiveAccount() {
        return accounts.given(EMAIL, "DOCENTE", "ACTIVO", AuthenticationService.derive(PASSWORD), false);
    }

    @Test
    @DisplayName("abre sesion y entrega token y CSRF cuando la contrasena es correcta")
    void login_credencialesCorrectas_abreSesion() {
        Account account = givenActiveAccount();

        AuthenticationService.NewSession opened = authentication.login(EMAIL, PASSWORD);

        assertThat(opened.account().id()).isEqualTo(account.id());
        assertThat(opened.token()).isNotBlank();
        assertThat(opened.csrfToken()).isNotBlank().isNotEqualTo(opened.token());
        assertThat(sessions.count()).isEqualTo(1);
    }

    @Test
    @DisplayName("rechaza la contrasena incorrecta y anota el intento fallido")
    void login_contrasenaIncorrecta_rechazaYCuenta() {
        givenActiveAccount();

        assertThatThrownBy(() -> authentication.login(EMAIL, "otra-clave-9"))
                .isInstanceOf(IdentityException.class)
                .extracting(error -> ((IdentityException) error).code()).isEqualTo("INVALID_CREDENTIALS");
        assertThat(attempts.failures).containsExactly(EMAIL);
        assertThat(sessions.count()).isZero();
    }

    @Test
    @DisplayName("un correo sin cuenta recibe el mismo error que una contrasena incorrecta (RN-29)")
    void login_correoSinCuenta_noRevelaQueNoExiste() {
        givenActiveAccount();

        IdentityException sinCuenta = capture(() -> authentication.login("nadie@sga.edu.co", PASSWORD));
        IdentityException claveMala = capture(() -> authentication.login(EMAIL, "otra-clave-9"));

        assertThat(sinCuenta.code()).isEqualTo(claveMala.code());
        assertThat(sinCuenta.getMessage()).isEqualTo(claveMala.getMessage());
        assertThat(sinCuenta.kind()).isEqualTo(claveMala.kind());
    }

    @Test
    @DisplayName("una cuenta inactiva no puede iniciar sesion")
    void login_cuentaInactiva_rechaza() {
        accounts.given(EMAIL, "DOCENTE", "INACTIVO", AuthenticationService.derive(PASSWORD), false);

        assertThatThrownBy(() -> authentication.login(EMAIL, PASSWORD))
                .isInstanceOf(IdentityException.class);
        assertThat(sessions.count()).isZero();
    }

    @Test
    @DisplayName("frena el correo tras diez intentos fallidos en la ventana")
    void login_demasiadosIntentos_frena() {
        givenActiveAccount();
        for (int attempt = 0; attempt < AuthenticationService.MAX_FAILED_ATTEMPTS; attempt++) {
            attempts.recordFailure(EMAIL);
        }

        IdentityException error = capture(() -> authentication.login(EMAIL, PASSWORD));

        assertThat(error.code()).isEqualTo("TOO_MANY_ATTEMPTS");
        assertThat(error.kind()).isEqualTo(Kind.TOO_MANY_ATTEMPTS);
    }

    @Test
    @DisplayName("el acceso correcto borra los intentos fallidos acumulados")
    void login_correcto_limpiaIntentos() {
        givenActiveAccount();
        attempts.recordFailure(EMAIL);
        attempts.recordFailure(EMAIL);

        authentication.login(EMAIL, PASSWORD);

        assertThat(attempts.failures).isEmpty();
    }

    @Test
    @DisplayName("vuelve a derivar la contrasena cuando la cuenta usa un factor de trabajo viejo")
    void login_factorAntiguo_reDeriva() {
        String salt = PasswordHashes.newSalt();
        Credential legacy = new Credential(salt,
                PasswordHashes.hash(PASSWORD, salt, PasswordHashes.LEGACY_ITERATIONS), PasswordHashes.LEGACY_ITERATIONS);
        Account account = accounts.given(EMAIL, "DOCENTE", "ACTIVO", legacy, false);

        authentication.login(EMAIL, PASSWORD);

        Credential upgraded = accounts.credentialOf(account.id()).orElseThrow();
        assertThat(upgraded.iterations()).isEqualTo(PasswordHashes.CURRENT_ITERATIONS);
        assertThat(upgraded.salt()).isNotEqualTo(salt);
        // La contrasena sigue sirviendo despues de la migracion.
        assertThat(authentication.login(EMAIL, PASSWORD).account().id()).isEqualTo(account.id());
    }

    @Test
    @DisplayName("exige correo y contrasena no vacios")
    void login_camposVacios_rechaza() {
        assertThat(capture(() -> authentication.login("", PASSWORD)).code()).isEqualTo("VALIDATION_ERROR");
        assertThat(capture(() -> authentication.login(EMAIL, "")).code()).isEqualTo("VALIDATION_ERROR");
    }

    @Test
    @DisplayName("authorize rechaza un token desconocido")
    void authorize_tokenDesconocido_rechaza() {
        assertThat(capture(() -> authentication.authorize("token-inventado", null, false)).kind())
                .isEqualTo(Kind.UNAUTHENTICATED);
        assertThat(capture(() -> authentication.authorize("", null, false)).kind())
                .isEqualTo(Kind.UNAUTHENTICATED);
    }

    @Test
    @DisplayName("authorize exige el rol pedido")
    void authorize_rolInsuficiente_rechaza() {
        givenActiveAccount();
        String token = authentication.login(EMAIL, PASSWORD).token();

        assertThat(capture(() -> authentication.authorize(token, Roles.ADMINISTRATOR, false)).kind())
                .isEqualTo(Kind.FORBIDDEN);
        assertThat(authentication.authorize(token, "DOCENTE", false).account().email()).isEqualTo(EMAIL);
    }

    @Test
    @DisplayName("con la contrasena pendiente de cambio solo pasan los caminos permitidos")
    void authorize_contrasenaPendiente_bloqueaSalvoExcepcion() {
        accounts.given(EMAIL, "DOCENTE", "ACTIVO", AuthenticationService.derive(PASSWORD), true);
        String token = authentication.login(EMAIL, PASSWORD).token();

        assertThat(capture(() -> authentication.authorize(token, null, false)).code())
                .isEqualTo("PASSWORD_CHANGE_REQUIRED");
        assertThat(authentication.authorize(token, null, true).account().mustChangePassword()).isTrue();
    }

    @Test
    @DisplayName("cerrar sesion invalida solo ese token")
    void logout_borraLaSesion() {
        givenActiveAccount();
        String token = authentication.login(EMAIL, PASSWORD).token();
        SessionContext session = authentication.authorize(token, null, false);

        authentication.logout(session);

        assertThat(sessions.count()).isZero();
        assertThat(capture(() -> authentication.authorize(token, null, false)).kind()).isEqualTo(Kind.UNAUTHENTICATED);
    }

    @Test
    @DisplayName("cambiar la contrasena exige la actual y cierra las demas sesiones")
    void changePassword_correcta_cierraOtrasSesiones() {
        givenActiveAccount();
        String primera = authentication.login(EMAIL, PASSWORD).token();
        authentication.login(EMAIL, PASSWORD);
        assertThat(sessions.count()).isEqualTo(2);
        SessionContext session = authentication.authorize(primera, null, false);

        authentication.changePassword(session, PASSWORD, "clave-nueva-2");

        assertThat(sessions.count()).isEqualTo(1);
        assertThat(authentication.authorize(primera, null, false)).isNotNull();
        assertThat(capture(() -> authentication.login(EMAIL, PASSWORD)).code()).isEqualTo("INVALID_CREDENTIALS");
        assertThat(authentication.login(EMAIL, "clave-nueva-2").token()).isNotBlank();
    }

    @Test
    @DisplayName("cambiar la contrasena rechaza la actual equivocada y las muy cortas")
    void changePassword_entradasInvalidas_rechaza() {
        givenActiveAccount();
        SessionContext session = authentication.authorize(authentication.login(EMAIL, PASSWORD).token(), null, false);

        assertThat(capture(() -> authentication.changePassword(session, "equivocada", "clave-nueva-2")).code())
                .isEqualTo("INVALID_CREDENTIALS");
        assertThat(capture(() -> authentication.changePassword(session, PASSWORD, "corta")).code())
                .isEqualTo("VALIDATION_ERROR");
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
