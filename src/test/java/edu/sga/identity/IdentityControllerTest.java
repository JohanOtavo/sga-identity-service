package edu.sga.identity;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import edu.sga.identity.domain.Account;
import edu.sga.identity.domain.AccountDirectory;
import edu.sga.identity.domain.AuthenticationService;
import edu.sga.identity.domain.BrandingService;
import edu.sga.identity.domain.IdentityException;
import edu.sga.identity.domain.IdentityException.Kind;
import edu.sga.identity.domain.PasswordResetService;
import edu.sga.identity.domain.Roles;
import edu.sga.identity.domain.SessionContext;
import jakarta.servlet.http.Cookie;
import java.time.OffsetDateTime;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Capa de presentacion: traduccion de HTTP, codigos de estado y cumplimiento del CSRF.
 *
 * <p>Las reglas de negocio se prueban aparte, sin servidor; aqui solo se comprueba el contrato
 * HTTP, con los servicios sustituidos por dobles.
 */
class IdentityControllerTest {
    private static final String SESSION_TOKEN = "token-de-sesion";
    private static final String CSRF_TOKEN = "token-csrf";

    private MockMvc mvc;
    private AuthenticationService authentication;
    private AccountDirectory accounts;
    private BrandingService branding;
    private PasswordResetService passwordResets;
    private RequestSecurity security;

    @BeforeEach
    void setUp() {
        authentication = org.mockito.Mockito.mock(AuthenticationService.class);
        accounts = org.mockito.Mockito.mock(AccountDirectory.class);
        branding = org.mockito.Mockito.mock(BrandingService.class);
        passwordResets = org.mockito.Mockito.mock(PasswordResetService.class);
        security = org.mockito.Mockito.mock(RequestSecurity.class);
        mvc = MockMvcBuilders
                .standaloneSetup(new IdentityController(authentication, accounts, branding, passwordResets, security))
                .setControllerAdvice(new ApiExceptionHandler())
                .build();
        when(security.sessionToken(any())).thenReturn(SESSION_TOKEN);
        when(security.sessionCookie(anyString(), any()))
                .thenAnswer(call -> org.springframework.http.ResponseCookie
                        .from(RequestSecurity.SESSION_COOKIE, call.getArgument(0))
                        .httpOnly(true).path("/").maxAge(call.getArgument(1, java.time.Duration.class)).build());
    }

    private Account account(String role) {
        return new Account(7L, "4321", "admin@sga.edu.co", role, "ACTIVO", false,
                null, OffsetDateTime.parse("2026-01-01T00:00:00Z"));
    }

    private SessionContext session(String role) {
        return new SessionContext("hash", account(role), CSRF_TOKEN, "csrf-hash",
                OffsetDateTime.parse("2026-01-01T00:30:00Z"));
    }

    @Test
    @DisplayName("el inicio de sesion devuelve la cuenta y fija la cookie httpOnly")
    void login_devuelveCuentaYCookie() throws Exception {
        when(authentication.login("admin@sga.edu.co", "clave-valida-1")).thenReturn(
                new AuthenticationService.NewSession(SESSION_TOKEN, CSRF_TOKEN, account(Roles.ADMINISTRATOR),
                        OffsetDateTime.parse("2026-01-01T00:30:00Z")));

        mvc.perform(post("/v1/identity/sessions").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"admin@sga.edu.co\",\"password\":\"clave-valida-1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value(Roles.ADMINISTRATOR))
                .andExpect(jsonPath("$.csrfToken").value(CSRF_TOKEN))
                .andExpect(cookie().httpOnly(RequestSecurity.SESSION_COOKIE, true));
    }

    @Test
    @DisplayName("las credenciales invalidas responden 401 con el sobre {code, message}")
    void login_credencialesInvalidas_401() throws Exception {
        when(authentication.login(anyString(), anyString())).thenThrow(
                new IdentityException(Kind.UNAUTHENTICATED, "INVALID_CREDENTIALS", "El correo o la contraseña no son correctos."));

        mvc.perform(post("/v1/identity/sessions").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"a@b.co\",\"password\":\"x\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"))
                .andExpect(jsonPath("$.message").exists());
    }

    @Test
    @DisplayName("demasiados intentos responden 429")
    void login_demasiadosIntentos_429() throws Exception {
        when(authentication.login(anyString(), anyString())).thenThrow(
                new IdentityException(Kind.TOO_MANY_ATTEMPTS, "TOO_MANY_ATTEMPTS", "Demasiados intentos fallidos."));

        mvc.perform(post("/v1/identity/sessions").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"a@b.co\",\"password\":\"x\"}"))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.code").value("TOO_MANY_ATTEMPTS"));
    }

    @Test
    @DisplayName("una escritura sin token CSRF valido responde 403 y no toca el negocio")
    void escritura_sinCsrf_403() throws Exception {
        when(authentication.authorize(eq(SESSION_TOKEN), any(), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));
        doThrow(new IdentityException(Kind.FORBIDDEN, "CSRF_REJECTED", "No fue posible validar el origen de la solicitud."))
                .when(security).verifyCsrf(any(), anyString());

        mvc.perform(patch("/v1/identity/accounts/7/role").contentType(MediaType.APPLICATION_JSON)
                        .cookie(new Cookie(RequestSecurity.SESSION_COOKIE, SESSION_TOKEN))
                        .content("{\"role\":\"DOCENTE\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("CSRF_REJECTED"));
        verify(accounts, never()).changeRole(anyLong(), anyString());
    }

    @Test
    @DisplayName("una lectura sin sesion responde 401")
    void lectura_sinSesion_401() throws Exception {
        when(authentication.authorize(any(), any(), anyBoolean())).thenThrow(
                new IdentityException(Kind.UNAUTHENTICATED, "UNAUTHENTICATED", "Inicia sesión para continuar."));

        mvc.perform(get("/v1/identity/accounts"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHENTICATED"));
    }

    @Test
    @DisplayName("un rol insuficiente responde 403")
    void lectura_rolInsuficiente_403() throws Exception {
        when(authentication.authorize(any(), eq(Roles.ADMINISTRATOR), anyBoolean())).thenThrow(
                new IdentityException(Kind.FORBIDDEN, "FORBIDDEN", "No tienes permiso para esta operación."));

        mvc.perform(get("/v1/identity/roles"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN"));
    }

    @Test
    @DisplayName("solicitar el restablecimiento responde 202 con un mensaje generico")
    void solicitarRestablecimiento_202() throws Exception {
        mvc.perform(post("/v1/identity/password-reset-requests").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"a@sga.edu.co\"}"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.message").exists());
        verify(passwordResets).requestLink("a@sga.edu.co");
    }

    @Test
    @DisplayName("un enlace de restablecimiento consumido responde 410")
    void confirmarRestablecimiento_enlaceInvalido_410() throws Exception {
        doThrow(new IdentityException(Kind.GONE, "RESET_TOKEN_INVALID", "El enlace vencio, ya se uso o no es valido."))
                .when(passwordResets).confirm(anyString(), anyString());

        mvc.perform(post("/v1/identity/password-resets").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"abc\",\"newPassword\":\"clave-nueva-2\"}"))
                .andExpect(status().isGone())
                .andExpect(jsonPath("$.code").value("RESET_TOKEN_INVALID"));
    }

    @Test
    @DisplayName("confirmar el restablecimiento con exito responde 204 sin cuerpo")
    void confirmarRestablecimiento_204() throws Exception {
        mvc.perform(post("/v1/identity/password-resets").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"abc\",\"newPassword\":\"clave-nueva-2\"}"))
                .andExpect(status().isNoContent());
        verify(passwordResets).confirm("abc", "clave-nueva-2");
    }

    @Test
    @DisplayName("la ultima cuenta administradora responde 409")
    void cambiarRol_ultimoAdministrador_409() throws Exception {
        when(authentication.authorize(any(), any(), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));
        when(accounts.changeRole(anyLong(), anyString())).thenThrow(new IdentityException(
                Kind.CONFLICT, "LAST_ADMINISTRATOR", "Debe permanecer al menos una cuenta administradora activa."));

        mvc.perform(patch("/v1/identity/accounts/7/role").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"role\":\"DOCENTE\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("LAST_ADMINISTRATOR"));
    }

    @Test
    @DisplayName("una cuenta inexistente responde 404")
    void consultarCuenta_inexistente_404() throws Exception {
        when(authentication.authorize(any(), any(), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));
        when(accounts.get(anyLong())).thenThrow(
                new IdentityException(Kind.NOT_FOUND, "ACCOUNT_NOT_FOUND", "No se encontró la cuenta."));

        mvc.perform(get("/v1/identity/accounts/404"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("ACCOUNT_NOT_FOUND"));
    }

    @Test
    @DisplayName("cerrar sesion borra la cookie")
    void logout_borraLaCookie() throws Exception {
        when(authentication.authorize(any(), any(), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));

        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                        .delete("/v1/identity/sessions/current"))
                .andExpect(status().isOk())
                .andExpect(cookie().maxAge(RequestSecurity.SESSION_COOKIE, 0));
    }

    @Test
    @DisplayName("la marca institucional se puede consultar sin sesion")
    void branding_lecturaPublica() throws Exception {
        when(branding.current()).thenReturn(
                new edu.sga.identity.domain.BrandingSettings("SGA", "/logo.svg", "#102030", "#405060"));

        mvc.perform(get("/v1/identity/branding"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.institutionName").value("SGA"))
                .andExpect(jsonPath("$.primaryColor").value("#102030"));
    }

    @Test
    @DisplayName("actualizar la marca exige sesion administradora y CSRF")
    void branding_actualiza() throws Exception {
        when(authentication.authorize(any(), eq(Roles.ADMINISTRATOR), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));
        when(branding.update(anyString(), any(), anyString(), anyString())).thenReturn(
                new edu.sga.identity.domain.BrandingSettings("Nueva", null, "#000000", "#ffffff"));

        mvc.perform(patch("/v1/identity/branding").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"institutionName\":\"Nueva\",\"primaryColor\":\"#000000\",\"accentColor\":\"#ffffff\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.institutionName").value("Nueva"))
                .andExpect(jsonPath("$.logoUrl").doesNotExist());
        verify(security).verifyCsrf(any(), anyString());
    }

    @Test
    @DisplayName("el listado de cuentas devuelve los datos de paginacion")
    void listarCuentas_devuelvePaginacion() throws Exception {
        when(authentication.authorize(any(), any(), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));
        when(accounts.list(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyInt(),
                org.mockito.ArgumentMatchers.anyInt()))
                .thenReturn(new edu.sga.identity.domain.AccountRepository.Page(
                        java.util.List.of(account(Roles.ADMINISTRATOR)), 1));

        mvc.perform(get("/v1/identity/accounts?page=0&pageSize=20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.pageSize").value(20))
                .andExpect(jsonPath("$.items[0].email").value("admin@sga.edu.co"));
    }

    @Test
    @DisplayName("el tamano de pagina se acota en la respuesta igual que en el negocio")
    void listarCuentas_acotaElTamano() throws Exception {
        when(authentication.authorize(any(), any(), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));
        when(accounts.list(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyInt(),
                org.mockito.ArgumentMatchers.anyInt()))
                .thenReturn(new edu.sga.identity.domain.AccountRepository.Page(java.util.List.of(), 0));

        mvc.perform(get("/v1/identity/accounts?page=-5&pageSize=5000"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.pageSize").value(AccountDirectory.MAX_PAGE_SIZE));
    }

    @Test
    @DisplayName("crear una cuenta devuelve la cuenta creada")
    void crearCuenta_devuelveLaCuenta() throws Exception {
        when(authentication.authorize(any(), eq(Roles.ADMINISTRATOR), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));
        when(accounts.create(anyString(), anyString(), anyString(), anyString())).thenReturn(account("DOCENTE"));

        mvc.perform(post("/v1/identity/accounts").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"personId\":\"4321\",\"email\":\"a@sga.edu.co\","
                                + "\"temporaryPassword\":\"temporal-123\",\"role\":\"DOCENTE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("DOCENTE"))
                .andExpect(jsonPath("$.accountId").value("7"));
    }

    @Test
    @DisplayName("crear una cuenta sobre una persona desconocida responde 404")
    void crearCuenta_personaDesconocida_404() throws Exception {
        when(authentication.authorize(any(), eq(Roles.ADMINISTRATOR), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));
        when(accounts.create(anyString(), anyString(), anyString(), anyString())).thenThrow(
                new IdentityException(Kind.NOT_FOUND, "PERSON_NOT_FOUND", "La persona no existe."));

        mvc.perform(post("/v1/identity/accounts").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"personId\":\"9\",\"email\":\"a@sga.edu.co\","
                                + "\"temporaryPassword\":\"temporal-123\",\"role\":\"DOCENTE\"}"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("PERSON_NOT_FOUND"));
    }

    @Test
    @DisplayName("cambiar el estado de una cuenta devuelve el estado nuevo")
    void cambiarEstado_devuelveElEstado() throws Exception {
        when(authentication.authorize(any(), eq(Roles.ADMINISTRATOR), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));
        when(accounts.changeStatus(anyLong(), anyString())).thenReturn(account(Roles.ADMINISTRATOR));

        mvc.perform(patch("/v1/identity/accounts/7/status").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"INACTIVO\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACTIVO"));
        verify(accounts).changeStatus(7L, "INACTIVO");
    }

    @Test
    @DisplayName("la lista de roles devuelve los tres del sistema")
    void roles_devuelveLosTres() throws Exception {
        when(authentication.authorize(any(), eq(Roles.ADMINISTRATOR), anyBoolean())).thenReturn(session(Roles.ADMINISTRATOR));

        mvc.perform(get("/v1/identity/roles"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items.length()").value(3));
    }

    @Test
    @DisplayName("la sesion actual devuelve el token CSRF para las escrituras siguientes")
    void sesionActual_devuelveCsrf() throws Exception {
        when(authentication.authorize(any(), any(), anyBoolean())).thenReturn(session("DOCENTE"));

        mvc.perform(get("/v1/identity/sessions/me"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csrfToken").value(CSRF_TOKEN))
                .andExpect(jsonPath("$.role").value("DOCENTE"));
    }

    @Test
    @DisplayName("el endpoint interno de rol exige CSRF solo cuando el gateway marca escritura")
    void interno_rol_exigeCsrfSoloEnEscritura() throws Exception {
        when(authentication.authorize(any(), any(), anyBoolean())).thenReturn(session("DOCENTE"));

        mvc.perform(get("/v1/identity/internal/session/role"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("DOCENTE"));
        verify(security, never()).verifyCsrf(any(), anyString());

        mvc.perform(get("/v1/identity/internal/session/role").header("X-SGA-Write-Request", "true"))
                .andExpect(status().isOk());
        verify(security).verifyCsrf(any(), anyString());
    }

    @Test
    @DisplayName("la sincronizacion interna solo admite el estado INACTIVO")
    void interno_sincronizarPersona() throws Exception {
        when(accounts.deactivatePerson("55")).thenReturn(2);

        mvc.perform(patch("/v1/identity/internal/people/55/status").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"INACTIVO\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.updatedAccounts").value(2));

        mvc.perform(patch("/v1/identity/internal/people/55/status").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ACTIVO\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
    }

    @Test
    @DisplayName("cambiar la propia contrasena responde sin cuerpo")
    void cambiarContrasena_sinCuerpo() throws Exception {
        when(authentication.authorize(any(), any(), anyBoolean())).thenReturn(session("DOCENTE"));

        mvc.perform(patch("/v1/identity/me/password").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"vieja-1234\",\"newPassword\":\"nueva-12345\"}"))
                .andExpect(status().isOk());
        verify(authentication).changePassword(any(), eq("vieja-1234"), eq("nueva-12345"));
    }

    @Test
    @DisplayName("los endpoints internos exigen el token entre servicios")
    void interno_sinTokenDeServicio_401() throws Exception {
        doThrow(new IdentityException(Kind.UNAUTHENTICATED, "UNAUTHENTICATED", "No tienes acceso a este recurso."))
                .when(security).requireServiceToken(any());

        mvc.perform(get("/v1/identity/internal/session/role"))
                .andExpect(status().isUnauthorized());
        verify(authentication, never()).authorize(any(), any(), anyBoolean());
    }
}
