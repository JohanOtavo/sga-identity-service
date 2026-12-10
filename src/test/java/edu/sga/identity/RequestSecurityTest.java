package edu.sga.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import edu.sga.identity.domain.IdentityException;
import edu.sga.identity.domain.Tokens;
import jakarta.servlet.http.Cookie;
import java.time.Duration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

/** Comprobaciones de transporte: cookie de sesion, origen de la escritura y token CSRF. */
class RequestSecurityTest {
    private static final String CSRF = "token-csrf-del-cliente";

    private RequestSecurity security;
    private String csrfHash;

    @BeforeEach
    void setUp() {
        security = new RequestSecurity();
        csrfHash = Tokens.sha256(CSRF);
    }

    private MockHttpServletRequest sameOriginWrite() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Host", "sga.edu.co");
        request.addHeader("X-Forwarded-Proto", "https");
        request.addHeader("Origin", "https://sga.edu.co");
        request.addHeader("X-CSRF-Token", CSRF);
        return request;
    }

    @Test
    @DisplayName("lee el token de la cookie de sesion y devuelve vacio si no esta")
    void sessionToken_leeLaCookie() {
        MockHttpServletRequest conCookie = new MockHttpServletRequest();
        conCookie.setCookies(new Cookie(RequestSecurity.SESSION_COOKIE, "abc123"));

        assertThat(security.sessionToken(conCookie)).isEqualTo("abc123");
        assertThat(security.sessionToken(new MockHttpServletRequest())).isEmpty();
    }

    @Test
    @DisplayName("la cookie de sesion es httpOnly, de ruta raiz y SameSite Lax")
    void sessionCookie_atributosDeSeguridad() {
        var cookie = security.sessionCookie("abc", Duration.ofMinutes(30));

        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getSameSite()).isEqualTo("Lax");
        assertThat(cookie.getPath()).isEqualTo("/");
        assertThat(cookie.getMaxAge()).isEqualTo(Duration.ofMinutes(30));
    }

    @Test
    @DisplayName("acepta una escritura del mismo origen con el token correcto")
    void verifyCsrf_mismoOrigen_acepta() {
        assertThatCode(() -> security.verifyCsrf(sameOriginWrite(), csrfHash)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("rechaza una escritura de otro origen aunque traiga el token")
    void verifyCsrf_otroOrigen_rechaza() {
        MockHttpServletRequest request = sameOriginWrite();
        request.removeHeader("Origin");
        request.addHeader("Origin", "https://sitio-malicioso.example");

        assertThat(capture(() -> security.verifyCsrf(request, csrfHash)).code()).isEqualTo("CSRF_REJECTED");
    }

    @Test
    @DisplayName("rechaza una escritura sin token CSRF o con uno equivocado")
    void verifyCsrf_tokenInvalido_rechaza() {
        MockHttpServletRequest sinToken = new MockHttpServletRequest();
        sinToken.addHeader("Host", "sga.edu.co");
        sinToken.addHeader("Origin", "http://sga.edu.co");

        assertThat(capture(() -> security.verifyCsrf(sinToken, csrfHash)).code()).isEqualTo("CSRF_REJECTED");
        assertThat(capture(() -> security.verifyCsrf(sameOriginWrite(), Tokens.sha256("otro"))).code())
                .isEqualTo("CSRF_REJECTED");
    }

    @Test
    @DisplayName("una aplicacion nativa no envia Origin pero sigue necesitando el token")
    void verifyCsrf_clienteNativo() {
        MockHttpServletRequest nativo = new MockHttpServletRequest();
        nativo.addHeader("X-SGA-Native-Client", "true");
        nativo.addHeader("X-CSRF-Token", CSRF);

        assertThatCode(() -> security.verifyCsrf(nativo, csrfHash)).doesNotThrowAnyException();

        MockHttpServletRequest sinToken = new MockHttpServletRequest();
        sinToken.addHeader("X-SGA-Native-Client", "true");

        assertThat(capture(() -> security.verifyCsrf(sinToken, csrfHash)).code()).isEqualTo("CSRF_REJECTED");
    }

    @Test
    @DisplayName("sin token entre servicios configurado, los endpoints internos se cierran")
    void requireServiceToken_sinConfigurar_rechaza() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("X-SGA-Service-Token", "a".repeat(40));

        // En las pruebas SERVICE_API_TOKEN no esta definido: el camino seguro es rechazar.
        assertThat(capture(() -> security.requireServiceToken(request)).code()).isEqualTo("UNAUTHENTICATED");
        assertThat(capture(() -> security.requireServiceToken(new MockHttpServletRequest())).code())
                .isEqualTo("UNAUTHENTICATED");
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
