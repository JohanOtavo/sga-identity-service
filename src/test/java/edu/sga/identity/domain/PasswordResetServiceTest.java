package edu.sga.identity.domain;

import static org.assertj.core.api.Assertions.assertThat;

import edu.sga.identity.domain.IdentityException.Kind;
import java.time.OffsetDateTime;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Reglas del restablecimiento por autoservicio (ADR-012), sin HTTP ni correo real. */
class PasswordResetServiceTest {
    private static final String EMAIL = "estudiante@sga.edu.co";
    private static final String PASSWORD = "clave-vieja-1";
    private static final String NEW_PASSWORD = "clave-nueva-2";

    private InMemoryAccountRepository accounts;
    private InMemorySessionRepository sessions;
    private InMemoryPasswordResetRepository requests;
    private InMemoryLoginAttemptRepository attempts;
    private RecordingResetNotifier notifier;
    private PasswordResetService resets;
    private AuthenticationService authentication;

    @BeforeEach
    void setUp() {
        accounts = new InMemoryAccountRepository();
        sessions = new InMemorySessionRepository(accounts);
        requests = new InMemoryPasswordResetRepository();
        attempts = new InMemoryLoginAttemptRepository();
        notifier = new RecordingResetNotifier();
        resets = new PasswordResetService(accounts, sessions, requests, attempts, notifier);
        authentication = new AuthenticationService(accounts, sessions, attempts);
    }

    private Account givenActiveAccount() {
        return accounts.given(EMAIL, "ESTUDIANTE", "ACTIVO", AuthenticationService.derive(PASSWORD), false);
    }

    @Test
    @DisplayName("emite un enlace cuando la cuenta existe y esta activa")
    void requestLink_cuentaActiva_envia() {
        givenActiveAccount();

        resets.requestLink(EMAIL);

        assertThat(notifier.sent).hasSize(1);
        assertThat(notifier.sent.getFirst().recipient()).isEqualTo(EMAIL);
        assertThat(requests.links).hasSize(1);
        // Solo se guarda el resumen: la base de datos nunca contiene el token usable.
        assertThat(requests.links.getFirst().tokenHash()).isNotEqualTo(notifier.sent.getFirst().token());
        assertThat(requests.links.getFirst().tokenHash()).hasSize(64);
    }

    @Test
    @DisplayName("un correo sin cuenta no envia nada y tampoco falla (RN-29)")
    void requestLink_correoSinCuenta_callaYNoEnvia() {
        givenActiveAccount();

        resets.requestLink("desconocido@sga.edu.co");

        assertThat(notifier.sent).isEmpty();
        assertThat(requests.links).isEmpty();
    }

    @Test
    @DisplayName("una cuenta inactiva no recibe enlace")
    void requestLink_cuentaInactiva_noEnvia() {
        accounts.given(EMAIL, "ESTUDIANTE", "INACTIVO", AuthenticationService.derive(PASSWORD), false);

        resets.requestLink(EMAIL);

        assertThat(notifier.sent).isEmpty();
    }

    @Test
    @DisplayName("admite como maximo tres solicitudes por hora")
    void requestLink_excedeElLimite_dejaDeEnviar() {
        givenActiveAccount();

        for (int attempt = 0; attempt < 5; attempt++) resets.requestLink(EMAIL);

        assertThat(notifier.sent).hasSize(PasswordResetService.MAX_REQUESTS_PER_HOUR);
        assertThat(requests.links).hasSize(PasswordResetService.MAX_REQUESTS_PER_HOUR);
    }

    @Test
    @DisplayName("rechaza un correo con forma invalida")
    void requestLink_correoInvalido_rechaza() {
        assertThat(capture(() -> resets.requestLink("sin-arroba")).code()).isEqualTo("VALIDATION_ERROR");
    }

    @Test
    @DisplayName("avisa cuando el correo institucional no esta configurado")
    void requestLink_sinCorreoConfigurado_avisa() {
        notifier.configured = false;

        IdentityException error = capture(() -> resets.requestLink(EMAIL));

        assertThat(error.code()).isEqualTo("MAIL_NOT_CONFIGURED");
        assertThat(error.kind()).isEqualTo(Kind.UNAVAILABLE);
    }

    @Test
    @DisplayName("el enlace cambia la contrasena, cierra sesiones y libera los intentos fallidos")
    void confirm_enlaceValido_cambiaLaContrasena() {
        Account account = givenActiveAccount();
        sessions.create("hash-1", account.id(), "csrf-hash", "csrf", OffsetDateTime.now().plusMinutes(30));
        attempts.recordFailure(EMAIL);
        resets.requestLink(EMAIL);
        String token = notifier.sent.getFirst().token();

        resets.confirm(token, NEW_PASSWORD);

        assertThat(sessions.count()).isZero();
        assertThat(attempts.failures).isEmpty();
        assertThat(authentication.login(EMAIL, NEW_PASSWORD).token()).isNotBlank();
        assertThat(capture(() -> authentication.login(EMAIL, PASSWORD)).code()).isEqualTo("INVALID_CREDENTIALS");
    }

    @Test
    @DisplayName("el mismo enlace no sirve dos veces")
    void confirm_enlaceYaUsado_rechaza() {
        givenActiveAccount();
        resets.requestLink(EMAIL);
        String token = notifier.sent.getFirst().token();
        resets.confirm(token, NEW_PASSWORD);

        IdentityException error = capture(() -> resets.confirm(token, "otra-clave-3"));

        assertThat(error.code()).isEqualTo("RESET_TOKEN_INVALID");
        assertThat(error.kind()).isEqualTo(Kind.GONE);
    }

    @Test
    @DisplayName("usar un enlace invalida los demas enlaces pendientes de esa cuenta (RN-31)")
    void confirm_invalidaLosOtrosEnlacesPendientes() {
        givenActiveAccount();
        resets.requestLink(EMAIL);
        resets.requestLink(EMAIL);
        String primero = notifier.sent.getFirst().token();
        String segundo = notifier.sent.get(1).token();

        resets.confirm(segundo, NEW_PASSWORD);

        assertThat(capture(() -> resets.confirm(primero, "otra-clave-3")).code()).isEqualTo("RESET_TOKEN_INVALID");
    }

    @Test
    @DisplayName("un enlace vencido no sirve")
    void confirm_enlaceVencido_rechaza() {
        Account account = givenActiveAccount();
        String token = Tokens.random();
        requests.create(Tokens.sha256(token), account.id(), OffsetDateTime.now().minusMinutes(1));

        assertThat(capture(() -> resets.confirm(token, NEW_PASSWORD)).code()).isEqualTo("RESET_TOKEN_INVALID");
    }

    @Test
    @DisplayName("rechaza un token manipulado o una contrasena que no cumple")
    void confirm_entradasInvalidas_rechaza() {
        givenActiveAccount();
        resets.requestLink(EMAIL);
        String token = notifier.sent.getFirst().token();

        assertThat(capture(() -> resets.confirm("corto", NEW_PASSWORD)).code()).isEqualTo("VALIDATION_ERROR");
        assertThat(capture(() -> resets.confirm(token, "corta")).code()).isEqualTo("VALIDATION_ERROR");
        // Un token de la longitud correcta pero que nadie emitio se rechaza al buscarlo.
        assertThat(capture(() -> resets.confirm(Tokens.random(), NEW_PASSWORD)).code())
                .isEqualTo("RESET_TOKEN_INVALID");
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
